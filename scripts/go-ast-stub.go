//go:build ignore

// 文件职责：基于 Go 标准库 AST 保留上游函数/方法签名与类型定义，按需掏空函数体并自动清理无用 import，提升 sing-box-lite 裁剪脚本抗上游补丁漂移能力。
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

type kvList []string

func (k *kvList) String() string { return strings.Join(*k, ",") }
func (k *kvList) Set(v string) error {
	*k = append(*k, v)
	return nil
}

type config struct {
	funcs              map[string]bool
	hasKeepFuncs       bool
	keepFuncs          map[string]bool
	keepExported       bool
	mode               string
	errorFuncs         map[string]bool
	errMsg             string
	custom             map[string]string
	guards             map[string]string
	clearStructFields  map[string]bool
	dropTypes          map[string]bool
	hasKeepTypes       bool
	keepTypes          map[string]bool
	dropUnexportedType bool
	dropVars           map[string]bool
	dropAllVars        bool
	ensureImports      []string
	dropBlankImports   bool
	dropUnusedImports  bool
}

func parseCSV(raw string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out[s] = true
		}
	}
	return out
}

func parseKVMap(items []string, flagName string) (map[string]string, error) {
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid -%s entry %q (expected Name=Expr)", flagName, item)
		}
		out[k] = strings.TrimSpace(v)
	}
	return out, nil
}

func main() {
	var (
		funcsFlag        = flag.String("funcs", "", "comma-separated function/method names to stub (* for all)")
		keepFuncsFlag    = flag.String("keep-funcs", "", "comma-separated function/method names to keep (drop others)")
		keepExportedFlag = flag.Bool("keep-exported", false, "drop unexported functions/methods unless explicitly kept")
		modeFlag         = flag.String("mode", "noop", "default stub mode: noop or error")
		errorFuncsFlag   = flag.String("error-funcs", "", "comma-separated function/method names forced to error mode")
		errMsgFlag       = flag.String("err", "omitted in sing-box-lite", "error message for error mode")
		clearFieldsFlag  = flag.String("clear-struct-fields", "", "comma-separated struct type names whose fields should be cleared")
		dropTypesFlag    = flag.String("drop-types", "", "comma-separated type names to drop (with their methods)")
		keepTypesFlag    = flag.String("keep-types", "", "comma-separated type names to keep (drop others)")
		dropUnexpTypes   = flag.Bool("drop-unexported-types", false, "drop unexported type declarations and their methods")
		dropVarsFlag     = flag.String("drop-vars", "", "comma-separated package-level var names to drop")
		dropAllVarsFlag  = flag.Bool("drop-all-vars", false, "drop all package-level var declarations")
		dropBlankImports = flag.Bool("drop-blank-imports", false, "drop blank (_ \"pkg\") imports")
		dropUnused       = flag.Bool("drop-unused-imports", true, "drop unused imports after AST rewrite")
		customFlags      kvList
		guardFlags       kvList
		ensureImpFlags   kvList
	)
	flag.Var(&customFlags, "custom", "repeatable Name=<go_stmt> custom body replacement")
	flag.Var(&guardFlags, "guard", "repeatable Name=<cond_expr> early zero-value return guard")
	flag.Var(&ensureImpFlags, "ensure-import", "repeatable import path to add if absent")
	flag.Parse()

	if flag.NArg() != 1 {
		failf("usage: go-ast-stub [flags] <file.go>")
	}
	filePath := flag.Arg(0)

	if *modeFlag != "noop" && *modeFlag != "error" {
		failf("invalid -mode %q (expected noop or error)", *modeFlag)
	}

	customMap, err := parseKVMap(customFlags, "custom")
	if err != nil {
		failf("%v", err)
	}
	guardMap, err := parseKVMap(guardFlags, "guard")
	if err != nil {
		failf("%v", err)
	}

	var hasKeepFuncs, hasKeepTypes bool
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "keep-funcs":
			hasKeepFuncs = true
		case "keep-types":
			hasKeepTypes = true
		}
	})

	cfg := config{
		funcs:              parseCSV(*funcsFlag),
		hasKeepFuncs:       hasKeepFuncs,
		keepFuncs:          parseCSV(*keepFuncsFlag),
		keepExported:       *keepExportedFlag,
		mode:               *modeFlag,
		errorFuncs:         parseCSV(*errorFuncsFlag),
		errMsg:             *errMsgFlag,
		custom:             customMap,
		guards:             guardMap,
		clearStructFields:  parseCSV(*clearFieldsFlag),
		dropTypes:          parseCSV(*dropTypesFlag),
		hasKeepTypes:       hasKeepTypes,
		keepTypes:          parseCSV(*keepTypesFlag),
		dropUnexportedType: *dropUnexpTypes,
		dropVars:           parseCSV(*dropVarsFlag),
		dropAllVars:        *dropAllVarsFlag,
		ensureImports:      ensureImpFlags,
		dropBlankImports:   *dropBlankImports,
		dropUnusedImports:  *dropUnused,
	}

	if err := runFile(filePath, cfg); err != nil {
		failf("%v", err)
	}
}

func failf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "go-ast-stub: "+format+"\n", args...)
	os.Exit(1)
}

func extractBuildHeader(src []byte) string {
	var lines []string
	for _, rawLine := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			if len(lines) > 0 {
				lines = append(lines, "")
			}
			continue
		}
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if strings.HasPrefix(trimmed, "//go:build ") || strings.HasPrefix(trimmed, "// +build ") {
			lines = append(lines, trimmed)
		}
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n\n"
}

func receiverBaseType(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	for {
		switch t := expr.(type) {
		case *ast.StarExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}

func matchFuncSet(fn *ast.FuncDecl, set map[string]bool) (string, bool) {
	if len(set) == 0 {
		return "", false
	}
	if recv := receiverBaseType(fn); recv != "" {
		key := recv + "." + fn.Name.Name
		if set[key] {
			return key, true
		}
	}
	if set[fn.Name.Name] {
		return fn.Name.Name, true
	}
	if set["*"] {
		return "*", true
	}
	return "", false
}

func matchFuncMap(fn *ast.FuncDecl, m map[string]string) (string, string, bool) {
	if len(m) == 0 {
		return "", "", false
	}
	if recv := receiverBaseType(fn); recv != "" {
		key := recv + "." + fn.Name.Name
		if v, ok := m[key]; ok {
			return key, v, true
		}
	}
	if v, ok := m[fn.Name.Name]; ok {
		return fn.Name.Name, v, true
	}
	return "", "", false
}

func isExplicitlyNamed(fn *ast.FuncDecl, cfg config) bool {
	if _, ok := matchFuncSet(fn, cfg.keepFuncs); ok {
		return true
	}
	if _, _, ok := matchFuncMap(fn, cfg.custom); ok {
		return true
	}
	if _, ok := matchFuncSet(fn, cfg.errorFuncs); ok {
		return true
	}
	if _, _, ok := matchFuncMap(fn, cfg.guards); ok {
		return true
	}
	if key, ok := matchFuncSet(fn, cfg.funcs); ok && key != "*" {
		return true
	}
	return false
}

type retSlot struct {
	typeExpr ast.Expr
	isError  bool
}

func flattenResults(results *ast.FieldList) []retSlot {
	if results == nil {
		return nil
	}
	var slots []retSlot
	for _, field := range results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		ident, ok := field.Type.(*ast.Ident)
		isErr := ok && ident.Name == "error"
		for i := 0; i < count; i++ {
			slots = append(slots, retSlot{typeExpr: field.Type, isError: isErr})
		}
	}
	return slots
}

func isNilableType(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.StarExpr, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType:
		return true
	case *ast.ArrayType:
		return t.Len == nil
	case *ast.Ident:
		return t.Name == "error"
	default:
		return false
	}
}

func printNode(fset *token.FileSet, node ast.Node) (string, error) {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, node); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func parseStmts(snippet string) ([]ast.Stmt, error) {
	if strings.TrimSpace(snippet) == "" {
		return nil, nil
	}
	wrapper := "package _stub\nfunc _() {\n" + snippet + "\n}\n"
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "custom.go", wrapper, 0)
	if err != nil {
		return nil, fmt.Errorf("parse custom body %q: %w", snippet, err)
	}
	if len(f.Decls) == 0 {
		return nil, nil
	}
	fn, ok := f.Decls[0].(*ast.FuncDecl)
	if !ok || fn.Body == nil {
		return nil, fmt.Errorf("invalid custom body %q", snippet)
	}
	return fn.Body.List, nil
}

func buildReturnStmts(fset *token.FileSet, results *ast.FieldList, useErr bool, errMsg string) ([]ast.Stmt, bool, error) {
	slots := flattenResults(results)
	if len(slots) == 0 {
		return nil, false, nil
	}
	errIdx := -1
	if useErr {
		for i := len(slots) - 1; i >= 0; i-- {
			if slots[i].isError {
				errIdx = i
				break
			}
		}
	}

	var lines []string
	var retExprs []string
	needErrors := false
	for i, slot := range slots {
		if i == errIdx {
			retExprs = append(retExprs, fmt.Sprintf("_stubErrors.New(%s)", strconv.Quote(errMsg)))
			needErrors = true
			continue
		}
		if isNilableType(slot.typeExpr) {
			retExprs = append(retExprs, "nil")
			continue
		}
		typeStr, err := printNode(fset, slot.typeExpr)
		if err != nil {
			return nil, false, err
		}
		varName := fmt.Sprintf("_stubRet%d", i)
		lines = append(lines, fmt.Sprintf("var %s %s", varName, typeStr))
		retExprs = append(retExprs, varName)
	}
	lines = append(lines, "return "+strings.Join(retExprs, ", "))
	stmts, err := parseStmts(strings.Join(lines, "\n"))
	if err != nil {
		return nil, false, err
	}
	return stmts, needErrors, nil
}

func buildStubBody(fset *token.FileSet, fn *ast.FuncDecl, cfg config, useErr bool, guardExpr string) (bool, error) {
	if fn.Body == nil {
		return false, nil
	}
	var allStmts []ast.Stmt
	if guardExpr != "" {
		zeroStmts, _, err := buildReturnStmts(fset, fn.Type.Results, false, "")
		if err != nil {
			return false, fmt.Errorf("build guard return for %s: %w", fn.Name.Name, err)
		}
		var guardLines []string
		for _, s := range zeroStmts {
			txt, err := printNode(fset, s)
			if err != nil {
				return false, err
			}
			guardLines = append(guardLines, txt)
		}
		if len(guardLines) == 0 {
			guardLines = []string{"return"}
		}
		gStmts, err := parseStmts(fmt.Sprintf("if %s {\n%s\n}", guardExpr, strings.Join(guardLines, "\n")))
		if err != nil {
			return false, fmt.Errorf("parse guard %q for %s: %w", guardExpr, fn.Name.Name, err)
		}
		allStmts = append(allStmts, gStmts...)
	}

	retStmts, needErr, err := buildReturnStmts(fset, fn.Type.Results, useErr, cfg.errMsg)
	if err != nil {
		return false, fmt.Errorf("build return for %s: %w", fn.Name.Name, err)
	}
	allStmts = append(allStmts, retStmts...)
	fn.Body = &ast.BlockStmt{List: allStmts}
	return needErr, nil
}

func runFile(filePath string, cfg config) error {
	info, err := os.Stat(filePath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", filePath, err)
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", filePath, err)
	}
	buildHeader := extractBuildHeader(raw)

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, raw, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("parse %s: %w", filePath, err)
	}

	// Track matches for all explicitly named target functions.
	matchedFuncs := make(map[string]bool)
	matchedKeep := make(map[string]bool)
	matchedCustom := make(map[string]bool)
	matchedErr := make(map[string]bool)
	matchedGuard := make(map[string]bool)
	droppedTypes := make(map[string]bool)

	// Pass 1: filter type declarations and clear struct fields where requested.
	var afterTypes []ast.Decl
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			afterTypes = append(afterTypes, decl)
			continue
		}
		var keptSpecs []ast.Spec
		for _, spec := range gd.Specs {
			ts := spec.(*ast.TypeSpec)
			name := ts.Name.Name
			drop := cfg.dropTypes[name] ||
				(cfg.dropUnexportedType && !ast.IsExported(name)) ||
				(cfg.hasKeepTypes && !cfg.keepTypes[name])
			if drop {
				droppedTypes[name] = true
				continue
			}
			if cfg.clearStructFields[name] {
				if _, isStruct := ts.Type.(*ast.StructType); isStruct {
					ts.Type = &ast.StructType{Struct: 1, Fields: &ast.FieldList{Opening: 1, Closing: 1}}
				}
			}
			keptSpecs = append(keptSpecs, spec)
		}
		if len(keptSpecs) > 0 {
			gd.Specs = keptSpecs
			gd.Lparen = token.NoPos
			gd.Rparen = token.NoPos
			if len(keptSpecs) > 1 {
				gd.Lparen = 1
			}
			afterTypes = append(afterTypes, gd)
		}
	}

	// Pass 2: filter vars and filter/rewrite functions.
	var finalDecls []ast.Decl
	needStubErrors := false

	for _, decl := range afterTypes {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok == token.VAR {
				if cfg.dropAllVars {
					continue
				}
				if len(cfg.dropVars) > 0 {
					var keptSpecs []ast.Spec
					for _, spec := range d.Specs {
						vs := spec.(*ast.ValueSpec)
						if len(vs.Values) == 1 && len(vs.Names) > 1 {
							anyDropped := false
							anyKept := false
							for _, n := range vs.Names {
								if cfg.dropVars[n.Name] {
									n.Name = "_"
									anyDropped = true
								} else if n.Name != "_" {
									anyKept = true
								}
							}
							if anyDropped && !anyKept {
								continue
							}
							keptSpecs = append(keptSpecs, vs)
							continue
						}
						var names []*ast.Ident
						var values []ast.Expr
						for i, n := range vs.Names {
							if cfg.dropVars[n.Name] {
								continue
							}
							names = append(names, n)
							if i < len(vs.Values) {
								values = append(values, vs.Values[i])
							}
						}
						if len(names) == 0 {
							continue
						}
						vs.Names = names
						if len(vs.Values) > 0 {
							vs.Values = values
						}
						keptSpecs = append(keptSpecs, vs)
					}
					if len(keptSpecs) == 0 {
						continue
					}
					d.Specs = keptSpecs
					if len(keptSpecs) == 1 {
						d.Lparen = token.NoPos
						d.Rparen = token.NoPos
					}
				}
			}
			finalDecls = append(finalDecls, d)

		case *ast.FuncDecl:
			recv := receiverBaseType(d)
			if recv != "" && droppedTypes[recv] {
				continue
			}

			explicit := isExplicitlyNamed(d, cfg)
			if k, ok := matchFuncSet(d, cfg.keepFuncs); ok {
				matchedKeep[k] = true
			}
			if cfg.hasKeepFuncs && !explicit {
				continue
			}
			if cfg.keepExported && !explicit {
				if !ast.IsExported(d.Name.Name) || (recv != "" && !ast.IsExported(recv)) {
					continue
				}
			}

			if k, customBody, ok := matchFuncMap(d, cfg.custom); ok {
				matchedCustom[k] = true
				stmts, err := parseStmts(customBody)
				if err != nil {
					return fmt.Errorf("function %s: %w", k, err)
				}
				d.Body = &ast.BlockStmt{List: stmts}
				if fk, ok := matchFuncSet(d, cfg.funcs); ok {
					matchedFuncs[fk] = true
				}
				if ek, ok := matchFuncSet(d, cfg.errorFuncs); ok {
					matchedErr[ek] = true
				}
				if gk, _, ok := matchFuncMap(d, cfg.guards); ok {
					matchedGuard[gk] = true
				}
				finalDecls = append(finalDecls, d)
				continue
			}

			fk, inFuncs := matchFuncSet(d, cfg.funcs)
			if inFuncs {
				matchedFuncs[fk] = true
			}
			ek, inErrFuncs := matchFuncSet(d, cfg.errorFuncs)
			if inErrFuncs {
				matchedErr[ek] = true
			}
			gk, guardExpr, inGuard := matchFuncMap(d, cfg.guards)
			if inGuard {
				matchedGuard[gk] = true
			}

			shouldStub := len(cfg.funcs) == 0 || inFuncs || inErrFuncs || inGuard
			if len(cfg.funcs) == 0 && !cfg.hasKeepFuncs && !cfg.keepExported && !inErrFuncs && !inGuard {
				shouldStub = false
			}
			if shouldStub {
				useErr := cfg.mode == "error" || inErrFuncs
				ne, err := buildStubBody(fset, d, cfg, useErr, guardExpr)
				if err != nil {
					return err
				}
				if ne {
					needStubErrors = true
				}
			}
			finalDecls = append(finalDecls, d)

		default:
			finalDecls = append(finalDecls, decl)
		}
	}

	// Verify all explicitly named function targets matched.
	checkMissing := func(flagName string, want []string, got map[string]bool) error {
		for _, name := range want {
			if name == "*" || got[name] {
				continue
			}
			return fmt.Errorf("-%s target %q not found in %s", flagName, name, filePath)
		}
		return nil
	}
	if err := checkMissing("funcs", sortedKeys(cfg.funcs), matchedFuncs); err != nil {
		return err
	}
	if err := checkMissing("keep-funcs", sortedKeys(cfg.keepFuncs), matchedKeep); err != nil {
		return err
	}
	if err := checkMissing("custom", sortedMapKeys(cfg.custom), matchedCustom); err != nil {
		return err
	}
	if err := checkMissing("error-funcs", sortedKeys(cfg.errorFuncs), matchedErr); err != nil {
		return err
	}
	if err := checkMissing("guard", sortedMapKeys(cfg.guards), matchedGuard); err != nil {
		return err
	}

	file.Decls = finalDecls
	file.Comments = nil

	// Ensure requested imports and optional _stubErrors "errors".
	if err := applyImports(file, cfg, needStubErrors); err != nil {
		return err
	}

	var buf bytes.Buffer
	if buildHeader != "" {
		buf.WriteString(buildHeader)
	}
	if err := format.Node(&buf, token.NewFileSet(), file); err != nil {
		return fmt.Errorf("format AST %s: %w", filePath, err)
	}
	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return fmt.Errorf("gofmt %s: %w\n%s", filePath, err, buf.String())
	}
	return os.WriteFile(filePath, formatted, info.Mode().Perm())
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedMapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func importCandidateIdents(spec *ast.ImportSpec) []string {
	if spec.Name != nil {
		if spec.Name.Name == "_" || spec.Name.Name == "." {
			return nil
		}
		return []string{spec.Name.Name}
	}
	impPath, err := strconv.Unquote(spec.Path.Value)
	if err != nil {
		return nil
	}
	base := path.Base(impPath)
	if isVersionSegment(base) {
		parent := path.Dir(impPath)
		if parent != "." && parent != "/" {
			base = path.Base(parent)
		}
	}
	cands := []string{base}
	if strings.Contains(base, "-") {
		parts := strings.Split(base, "-")
		if last := parts[len(parts)-1]; last != "" {
			cands = append(cands, last)
		}
		if first := parts[0]; first != "" {
			cands = append(cands, first)
		}
	}
	return cands
}

func collectFuncLocals(fn *ast.FuncDecl) map[string]bool {
	locals := make(map[string]bool)
	addList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				if n.Name != "" && n.Name != "_" {
					locals[n.Name] = true
				}
			}
		}
	}
	addList(fn.Recv)
	addList(fn.Type.Params)
	addList(fn.Type.Results)
	return locals
}

func collectUsedIdents(file *ast.File) map[string]bool {
	used := make(map[string]bool)
	var walkNode func(n ast.Node, locals map[string]bool)
	walkNode = func(n ast.Node, locals map[string]bool) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(cur ast.Node) bool {
			if cur == nil {
				return false
			}
			if fn, ok := cur.(*ast.FuncDecl); ok {
				fnLocals := collectFuncLocals(fn)
				if fn.Type != nil {
					walkNode(fn.Type, locals)
				}
				if fn.Body != nil {
					walkNode(fn.Body, fnLocals)
				}
				return false
			}
			if sel, ok := cur.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && !locals[id.Name] {
					used[id.Name] = true
				}
			}
			return true
		})
	}
	for _, decl := range file.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			continue
		}
		walkNode(decl, nil)
	}
	return used
}

func applyImports(file *ast.File, cfg config, needStubErrors bool) error {
	existingPaths := make(map[string]bool)
	hasStubErrors := false
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			continue
		}
		for _, spec := range gd.Specs {
			is := spec.(*ast.ImportSpec)
			p, err := strconv.Unquote(is.Path.Value)
			if err != nil {
				continue
			}
			if is.Name != nil && is.Name.Name == "_stubErrors" && p == "errors" {
				hasStubErrors = true
			}
			if is.Name == nil {
				existingPaths[p] = true
			}
		}
	}

	var toAdd []*ast.ImportSpec
	for _, impPath := range cfg.ensureImports {
		impPath = strings.TrimSpace(impPath)
		if impPath == "" || existingPaths[impPath] {
			continue
		}
		toAdd = append(toAdd, &ast.ImportSpec{
			Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(impPath)},
		})
		existingPaths[impPath] = true
	}
	if needStubErrors && !hasStubErrors {
		toAdd = append(toAdd, &ast.ImportSpec{
			Name: ast.NewIdent("_stubErrors"),
			Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote("errors")},
		})
	}

	if len(toAdd) > 0 {
		var impDecl *ast.GenDecl
		for _, decl := range file.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
				impDecl = gd
				break
			}
		}
		if impDecl == nil {
			impDecl = &ast.GenDecl{Tok: token.IMPORT, Lparen: 1}
			file.Decls = append([]ast.Decl{impDecl}, file.Decls...)
		} else if len(impDecl.Specs) > 0 || len(toAdd) > 1 {
			impDecl.Lparen = 1
		}
		for _, s := range toAdd {
			impDecl.Specs = append(impDecl.Specs, s)
		}
	}

	used := collectUsedIdents(file)
	if needStubErrors {
		used["_stubErrors"] = true
	}

	var nextDecls []ast.Decl
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			nextDecls = append(nextDecls, decl)
			continue
		}
		var kept []ast.Spec
		for _, spec := range gd.Specs {
			is := spec.(*ast.ImportSpec)
			if is.Name != nil && is.Name.Name == "_" {
				if cfg.dropBlankImports {
					continue
				}
				kept = append(kept, is)
				continue
			}
			if is.Name != nil && is.Name.Name == "." {
				kept = append(kept, is)
				continue
			}
			if !cfg.dropUnusedImports {
				kept = append(kept, is)
				continue
			}
			keep := false
			for _, ident := range importCandidateIdents(is) {
				if used[ident] {
					keep = true
					break
				}
			}
			if keep {
				kept = append(kept, is)
			}
		}
		if len(kept) == 0 {
			continue
		}
		gd.Specs = kept
		if len(kept) == 1 {
			gd.Lparen = token.NoPos
			gd.Rparen = token.NoPos
		} else {
			gd.Lparen = 1
		}
		nextDecls = append(nextDecls, gd)
	}
	file.Decls = nextDecls
	return nil
}
