// 文件职责：基于应用行为向量、生物钟作息、硬件 OUI 与跨网段特征执行多信号概率推理，输出人口学特征、职业角色、大五人格、MBTI 倾向、消费层级与兴趣图谱。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

type ProfileCandidate struct {
	Label          string  `json:"label"`
	ProbabilityPct float64 `json:"probabilityPct"`
}

type ProfileTraitInference struct {
	Label      string             `json:"label"`
	SubLabel   string             `json:"subLabel,omitempty"`
	Confidence int                `json:"confidence"`
	Evidence   []string           `json:"evidence,omitempty"`
	Candidates []ProfileCandidate `json:"candidates,omitempty"`
}

type BigFiveScores struct {
	Openness          int `json:"openness"`
	Conscientiousness int `json:"conscientiousness"`
	Extraversion      int `json:"extraversion"`
	Agreeableness     int `json:"agreeableness"`
	Stability         int `json:"stability"`
}

type PersonalityProfile struct {
	MBTITendency string        `json:"mbtiTendency"`
	Archetype    string        `json:"archetype,omitempty"`
	Summary      string        `json:"summary"`
	BigFive      BigFiveScores `json:"bigFive"`
	Confidence   int           `json:"confidence"`
	Evidence     []string      `json:"evidence,omitempty"`
}

type InterestAffinity struct {
	Topic    string `json:"topic"`
	Score    int    `json:"score"`
	Evidence string `json:"evidence,omitempty"`
}

type SocioeconomicProfile struct {
	Tier            string   `json:"tier"`
	TechSavviness   int      `json:"techSavviness"`
	GlobalIndex     int      `json:"globalIndex"`
	NightOwlIndex   int      `json:"nightOwlIndex"`
	WorkLifeBalance string   `json:"workLifeBalance"`
	Confidence      int      `json:"confidence"`
	Evidence        []string `json:"evidence,omitempty"`
}

type DeepPersonaProfile struct {
	DataQuality        string                    `json:"dataQuality"` // high | medium | low | insufficient | non_human | multi_user
	SampleNote         string                    `json:"sampleNote"`
	ConfidenceOverall  int                       `json:"confidenceOverall"`
	EffectiveMinutes   int                       `json:"effectiveMinutes"`
	HistoricalDaysUsed int                       `json:"historicalDaysUsed,omitempty"`
	Gender             ProfileTraitInference     `json:"gender"`
	AgeBracket         ProfileTraitInference     `json:"ageBracket"`
	Occupation         ProfileTraitInference     `json:"occupation"`
	FamilyRole         string                    `json:"familyRole"`
	LifeStage          string                    `json:"lifeStage"`
	Personality        PersonalityProfile        `json:"personality"`
	Psychodynamics     PsychodynamicTriadProfile `json:"psychodynamics"`
	Socioeconomic      SocioeconomicProfile      `json:"socioeconomic"`
	Interests          []InterestAffinity        `json:"interests,omitempty"`
	KeyTakeaways       []string                  `json:"keyTakeaways,omitempty"`
	CareSuggestions    []DeviceProfileSuggestion `json:"careSuggestions,omitempty"`
	BehaviorDossier    string                    `json:"behaviorDossier"`
}

const (
	psycheBucketNone uint8 = iota
	psycheBucketDevAI
	psycheBucketWorkFin
	psycheBucketShortVideo
	psycheBucketLongMedia
	psycheBucketGaming
	psycheBucketSocialIM
	psycheBucketAestheticLife
	psycheBucketHomeCare
	psycheBucketDeepRead
)

type appSignalRule struct {
	keywords     []string
	maleBias     float64 // [-1.0, +1.0]; negative=female, positive=male
	ageWeights   [6]float64
	occWeights   map[string]float64
	tierBoost    float64
	techBoost    float64
	interests    []string
	bigFive      [5]float64 // O, C, E, A, S deltas
	psycheBucket uint8
}

type matchedAppSignal struct {
	appName   string
	category  AppCategory
	weight    float64
	interestW float64
	rule      *appSignalRule
}

var (
	ageBrackets = [6]struct{ label, sub string }{
		{"13–18 岁 · 青少年", "Z世代中学阶段"},
		{"18–24 岁 · 高校青年", "Z世代 / 大学生"},
		{"25–34 岁 · 职场新锐", "千禧一代主力"},
		{"35–44 岁 · 社会中坚", "职场资深 / 家庭支柱"},
		{"45–54 岁 · 成熟稳健", "中年务实群体"},
		{"55+ 岁 · 银发长辈", "中老年 / 退休长辈"},
	}

	occDescriptions = map[string]string{
		"软件工程 / AI 研发":   "高频代码托管、AI 编程助手或容器/开发生态工具",
		"AI 前沿探索 / 科研": "高频使用主流大模型与知识库工具链",
		"金融 / 投资理财":    "持续关注行情走势、券商交易或加密资产",
		"内容创作 / 新媒体":   "长时段沉浸视觉/社区/长短视频平台并伴随互动发布",
		"互联网产品 / 职场白领": "高频办公协同、即时通讯与知识管理文档",
		"跨境 / 国际商务":    "高出海代理比重、境外即时通讯与跨国资讯流",
		"高校学生 / 考学群体":  "B站/社区学习与晚间文娱游戏交替活跃",
		"电竞 / 重度游戏":    "Steam/主机/竞技游戏长时间连续沉浸",
		"居家生活 / 家庭采购":  "综合电商、本地生活、健康问诊与家庭泛娱乐",
		"商务管理 / 差旅出行":  "差旅预订、新能源汽车生态、金融与商务协作组合",
	}

	mbtiArchetypes = map[string]struct{ archetype, summary string }{
		"INTJ": {"战略构建型", "高开放性与深度专注倾向，偏好独立思考与系统化工具，深夜或长时段心流特征显著"},
		"INTP": {"逻辑探索型", "对新技术与冷门知识保持强好奇心，多主题横向跳转且追求高信息密度"},
		"ENTJ": {"效率统御型", "目标感强、协作与工具链路紧凑，工作时段输出节奏高效且跨境信息获取积极"},
		"ENTP": {"前沿思辨型", "视野开放、高频跨界切换社交与技术社区，乐于尝鲜新平台与前沿工具"},
		"INFJ": {"内省洞察型", "作息偏向深沉克制，关注人文内容、创意社区与有深度的信息流"},
		"INFP": {"灵感漫游型", "审美与情绪价值敏感，习惯沉浸于影音、音乐与兴趣社区并保持低社交噪音"},
		"ENFJ": {"社群协调型", "社交连接广泛、兼顾职场协作与生活社群分享，作息与互动平衡"},
		"ENFP": {"潮流探索型", "社交与娱乐活力充沛，兴趣迁移快、对新鲜消费与内容趋势高度敏感"},
		"ISTJ": {"严谨秩序型", "作息极其规律、应用使用集中且目的明确，几乎不受无关娱乐碎片干扰"},
		"ISFJ": {"规律守护型", "偏好稳定可信的主流应用与生活服务，作息温和稳健且注重家庭实用需求"},
		"ESTJ": {"务实执行型", "注重现实效率与事务推进，兼具社交沟通、商务管理与理性消费特征"},
		"ESFJ": {"温情联结型", "高频维系亲友社交与家庭生活采购，作息稳定且社区归属感强"},
		"ISTP": {"极简实战型", "直接切入核心工具或竞技娱乐，低社交冗余、强调即时反馈与操控感"},
		"ISFP": {"静享体验型", "偏好质感消费、音乐影像与随性浏览，追求轻松舒适的数字体验"},
		"ESTP": {"即时行动力", "高节奏切换与感官刺激偏好，热衷竞技对抗、即时资讯与潮流消费"},
		"ESFP": {"乐活社交派", "娱乐与社交互动双高，活跃时段广且热爱短视频、购物与分享型社区"},
	}

	appSignalMatrix = []appSignalRule{
		{[]string{"github", "cursor", "docker", "stackoverflow", "sourcehut", "models.dev"}, 0.45, [6]float64{0.05, 0.30, 0.45, 0.16, 0.04, 0}, map[string]float64{"软件工程 / AI 研发": 3.4, "高校学生 / 考学群体": 0.9}, 0.4, 26, []string{"软件工程与开源", "效率工具与开发栈"}, [5]float64{18, 12, -8, 0, 6}, psycheBucketDevAI},
		{[]string{"openai", "chatgpt", "claude", "anthropic", "gemini", "grok", "magpie", "exa"}, 0.25, [6]float64{0.06, 0.28, 0.42, 0.18, 0.06, 0}, map[string]float64{"软件工程 / AI 研发": 2.4, "AI 前沿探索 / 科研": 3.0, "互联网产品 / 职场白领": 1.2}, 0.5, 22, []string{"生成式 AI 与前沿科技"}, [5]float64{22, 8, -4, 0, 4}, psycheBucketDevAI},
		{[]string{"notion", "obsidian", "飞书", "钉钉", "onedrive", "microsoft"}, 0.05, [6]float64{0.02, 0.15, 0.45, 0.28, 0.10, 0}, map[string]float64{"互联网产品 / 职场白领": 2.5, "商务管理 / 差旅出行": 1.2, "软件工程 / AI 研发": 0.9}, 0.25, 8, []string{"协同办公与知识沉淀"}, [5]float64{6, 18, 6, 8, 8}, psycheBucketWorkFin},
		{[]string{"tradingview", "富途", "crypto", "加密", "paypal", "银行"}, 0.35, [6]float64{0, 0.08, 0.36, 0.34, 0.18, 0.04}, map[string]float64{"金融 / 投资理财": 3.2, "商务管理 / 差旅出行": 1.3}, 0.75, 10, []string{"金融投资与宏观市场"}, [5]float64{6, 14, 0, -4, 6}, psycheBucketWorkFin},
		{[]string{"小红书"}, -0.78, [6]float64{0.12, 0.36, 0.36, 0.12, 0.04, 0}, map[string]float64{"内容创作 / 新媒体": 2.2, "居家生活 / 家庭采购": 1.5, "互联网产品 / 职场白领": 0.8}, 0.3, 0, []string{"生活方式与种草测评"}, [5]float64{12, -2, 12, 10, -2}, psycheBucketAestheticLife},
		{[]string{"微博"}, -0.42, [6]float64{0.12, 0.35, 0.36, 0.12, 0.05, 0}, map[string]float64{"内容创作 / 新媒体": 1.8, "互联网产品 / 职场白领": 0.8}, 0.2, 0, []string{"娱乐热榜与社交动态"}, [5]float64{8, -4, 16, 6, -4}, psycheBucketSocialIM},
		{[]string{"instagram"}, -0.42, [6]float64{0.12, 0.35, 0.36, 0.12, 0.05, 0}, map[string]float64{"内容创作 / 新媒体": 1.8, "互联网产品 / 职场白领": 0.8}, 0.25, 2, []string{"视觉美学与社交动态"}, [5]float64{10, -2, 14, 8, -2}, psycheBucketAestheticLife},
		{[]string{"淘宝", "天猫"}, -0.46, [6]float64{0.03, 0.20, 0.38, 0.24, 0.11, 0.04}, map[string]float64{"居家生活 / 家庭采购": 2.3}, 0.15, 0, []string{"品质电商与日常消费"}, [5]float64{2, 2, 6, 8, 0}, psycheBucketHomeCare},
		{[]string{"京东"}, 0.16, [6]float64{0.02, 0.16, 0.40, 0.26, 0.12, 0.04}, map[string]float64{"居家生活 / 家庭采购": 2.1, "互联网产品 / 职场白领": 0.9}, 0.22, 4, []string{"数码家电与品质电商"}, [5]float64{2, 8, 2, 6, 4}, psycheBucketHomeCare},
		{[]string{"支付宝", "alipay"}, 0.0, [6]float64{0.02, 0.16, 0.36, 0.26, 0.14, 0.06}, map[string]float64{"居家生活 / 家庭采购": 1.6, "金融 / 投资理财": 1.2}, 0.15, 2, []string{"移动支付与日常金融"}, [5]float64{0, 8, 4, 6, 4}, psycheBucketHomeCare},
		{[]string{"拼多多"}, -0.25, [6]float64{0.02, 0.10, 0.22, 0.26, 0.24, 0.16}, map[string]float64{"居家生活 / 家庭采购": 2.5}, -0.35, -4, []string{"高性价比网购补贴"}, [5]float64{-2, 4, 2, 6, 2}, psycheBucketHomeCare},
		{[]string{"阿里健康"}, -0.15, [6]float64{0, 0.04, 0.15, 0.25, 0.28, 0.28}, map[string]float64{"居家生活 / 家庭采购": 2.0}, 0.05, 0, []string{"健康管理与医疗保健"}, [5]float64{-2, 10, -2, 10, 0}, psycheBucketHomeCare},
		{[]string{"今日头条"}, 0.22, [6]float64{0.01, 0.05, 0.14, 0.24, 0.28, 0.28}, map[string]float64{"居家生活 / 家庭采购": 1.4}, -0.15, -4, []string{"时政要闻与社会资讯"}, [5]float64{0, 4, 2, 4, 4}, psycheBucketDeepRead},
		{[]string{"快手"}, 0.05, [6]float64{0.04, 0.12, 0.22, 0.22, 0.22, 0.18}, map[string]float64{"居家生活 / 家庭采购": 1.4, "内容创作 / 新媒体": 0.9}, -0.25, -4, []string{"下沉短视频与生活记录"}, [5]float64{2, -6, 8, 6, 0}, psycheBucketShortVideo},
		{[]string{"爱奇艺", "腾讯视频", "优酷"}, -0.35, [6]float64{0.06, 0.18, 0.30, 0.24, 0.14, 0.08}, map[string]float64{"居家生活 / 家庭采购": 1.1, "内容创作 / 新媒体": 0.9}, 0.1, 0, []string{"剧集综艺与院线长视频"}, [5]float64{4, -2, 4, 8, 0}, psycheBucketLongMedia},
		{[]string{"netflix", "disney", "hbo", "prime video"}, 0.05, [6]float64{0.05, 0.24, 0.40, 0.22, 0.07, 0.02}, map[string]float64{"跨境 / 国际商务": 1.4, "内容创作 / 新媒体": 1.0}, 0.45, 6, []string{"海外流媒体与高分剧集"}, [5]float64{12, 0, 2, 4, 4}, psycheBucketLongMedia},
		{[]string{"哔哩哔哩", "bilibili"}, 0.22, [6]float64{0.20, 0.44, 0.28, 0.06, 0.02, 0}, map[string]float64{"高校学生 / 考学群体": 2.2, "软件工程 / AI 研发": 0.9, "内容创作 / 新媒体": 1.2}, 0.05, 6, []string{"二次元 / 知识科普长视频"}, [5]float64{12, 0, 2, 4, 0}, psycheBucketLongMedia},
		{[]string{"youtube", "twitch"}, 0.28, [6]float64{0.10, 0.28, 0.38, 0.16, 0.06, 0.02}, map[string]float64{"跨境 / 国际商务": 1.3, "AI 前沿探索 / 科研": 1.0, "内容创作 / 新媒体": 1.0}, 0.25, 8, []string{"海外科技评测与视频生态"}, [5]float64{14, 2, 0, 2, 2}, psycheBucketLongMedia},
		{[]string{"抖音", "tiktok"}, -0.08, [6]float64{0.14, 0.30, 0.32, 0.14, 0.06, 0.04}, map[string]float64{"内容创作 / 新媒体": 1.6}, 0.0, 0, []string{"高频信息流短视频"}, [5]float64{4, -10, 12, 4, -4}, psycheBucketShortVideo},
		{[]string{"steam", "playstation", "nintendo", "王者", "腾讯游戏", "米哈游", "supercell"}, 0.52, [6]float64{0.22, 0.42, 0.28, 0.07, 0.01, 0}, map[string]float64{"电竞 / 重度游戏": 3.5, "高校学生 / 考学群体": 1.4}, 0.2, 6, []string{"主机 / PC 沉浸游戏"}, [5]float64{8, -6, 4, -2, -2}, psycheBucketGaming},
		{[]string{"telegram", "discord", "twitter", "x (", "reddit"}, 0.32, [6]float64{0.08, 0.32, 0.40, 0.15, 0.04, 0.01}, map[string]float64{"跨境 / 国际商务": 2.0, "AI 前沿探索 / 科研": 1.1, "金融 / 投资理财": 0.9}, 0.25, 14, []string{"海外实时资讯与极客社群"}, [5]float64{14, 0, 8, 0, 0}, psycheBucketSocialIM},
		{[]string{"whatsapp", "facebook", "meta"}, 0.05, [6]float64{0.02, 0.14, 0.34, 0.28, 0.16, 0.06}, map[string]float64{"跨境 / 国际商务": 2.2, "互联网产品 / 职场白领": 0.9}, 0.2, 6, []string{"海外社交与跨境联络"}, [5]float64{6, 4, 14, 8, 2}, psycheBucketSocialIM},
		{[]string{"携程", "蔚来", "滴滴"}, 0.10, [6]float64{0, 0.12, 0.40, 0.32, 0.12, 0.04}, map[string]float64{"商务管理 / 差旅出行": 2.4, "互联网产品 / 职场白领": 1.0}, 0.45, 2, []string{"商旅出行与品质生活"}, [5]float64{4, 10, 8, 6, 6}, psycheBucketWorkFin},
		{[]string{"美团"}, 0.02, [6]float64{0.02, 0.20, 0.42, 0.24, 0.09, 0.03}, map[string]float64{"居家生活 / 家庭采购": 1.8, "互联网产品 / 职场白领": 0.9}, 0.15, 0, []string{"本地生活与即时外卖"}, [5]float64{2, 4, 6, 6, 2}, psycheBucketHomeCare},
		{[]string{"boss"}, 0.0, [6]float64{0, 0.26, 0.50, 0.20, 0.04, 0}, map[string]float64{"互联网产品 / 职场白领": 1.8, "软件工程 / AI 研发": 1.0}, 0.0, 2, []string{"职业跃迁与求职动态"}, [5]float64{4, 8, 4, 2, -6}, psycheBucketWorkFin},
		{[]string{"spotify", "apple music", "网易云", "qq音乐"}, -0.05, [6]float64{0.12, 0.32, 0.36, 0.14, 0.04, 0.02}, nil, 0.2, 2, []string{"流媒体音乐与白噪音伴学"}, [5]float64{10, 4, 2, 8, 4}, psycheBucketAestheticLife},
		{[]string{"知乎"}, 0.25, [6]float64{0.04, 0.24, 0.44, 0.20, 0.06, 0.02}, map[string]float64{"互联网产品 / 职场白领": 1.2, "高校学生 / 考学群体": 1.0}, 0.15, 4, []string{"深度问答与行业讨论"}, [5]float64{12, 6, -2, 0, 4}, psycheBucketDeepRead},
		{[]string{"维基百科", "wikipedia"}, 0.20, [6]float64{0.08, 0.30, 0.36, 0.18, 0.06, 0.02}, map[string]float64{"AI 前沿探索 / 科研": 1.8, "高校学生 / 考学群体": 1.4}, 0.1, 10, []string{"百科检索与深度求知"}, [5]float64{16, 8, -4, 2, 4}, psycheBucketDeepRead},
		{[]string{"brave"}, 0.38, [6]float64{0.04, 0.24, 0.44, 0.20, 0.06, 0.02}, map[string]float64{"软件工程 / AI 研发": 1.8, "跨境 / 国际商务": 1.2}, 0.25, 18, []string{"隐私优先浏览与极客工具"}, [5]float64{14, 10, -4, 0, 6}, psycheBucketDevAI},
		{[]string{"百度"}, 0.08, [6]float64{0.04, 0.16, 0.28, 0.24, 0.18, 0.10}, map[string]float64{"居家生活 / 家庭采购": 0.8, "互联网产品 / 职场白领": 0.8}, 0.0, 0, []string{"综合信息检索"}, [5]float64{2, 4, 0, 2, 2}, psycheBucketDeepRead},
		{[]string{"微信", "qq"}, 0.0, [6]float64{0.06, 0.18, 0.26, 0.22, 0.16, 0.12}, nil, 0.0, 0, []string{"日常即时通讯"}, [5]float64{0, 4, 12, 12, 4}, psycheBucketSocialIM},
		{[]string{"home assistant", "小米", "涂鸦"}, 0.35, [6]float64{0, 0.08, 0.38, 0.36, 0.14, 0.04}, map[string]float64{"软件工程 / AI 研发": 1.0, "居家生活 / 家庭采购": 1.0}, 0.35, 16, []string{"智能家居自动化控制"}, [5]float64{10, 12, -2, 4, 8}, psycheBucketHomeCare},
	}

	categoryFallbackRules = map[AppCategory]*appSignalRule{
		AppCategoryAIDev:       {maleBias: 0.30, ageWeights: [6]float64{0.05, 0.28, 0.44, 0.18, 0.05, 0}, occWeights: map[string]float64{"软件工程 / AI 研发": 2.2, "AI 前沿探索 / 科研": 1.8}, tierBoost: 0.3, techBoost: 18, interests: []string{"效率工具与开发栈"}, bigFive: [5]float64{16, 10, -4, 0, 4}, psycheBucket: psycheBucketDevAI},
		AppCategoryGaming:      {maleBias: 0.40, ageWeights: [6]float64{0.20, 0.42, 0.28, 0.08, 0.02, 0}, occWeights: map[string]float64{"电竞 / 重度游戏": 2.6, "高校学生 / 考学群体": 1.2}, tierBoost: 0.15, techBoost: 4, interests: []string{"数字娱乐与竞技游戏"}, bigFive: [5]float64{6, -4, 4, 0, 0}, psycheBucket: psycheBucketGaming},
		AppCategoryGamingMusic: {maleBias: 0.25, ageWeights: [6]float64{0.16, 0.38, 0.32, 0.10, 0.03, 0.01}, occWeights: map[string]float64{"电竞 / 重度游戏": 1.8, "高校学生 / 考学群体": 1.0}, tierBoost: 0.15, techBoost: 4, interests: []string{"数字娱乐与流媒体音乐"}, bigFive: [5]float64{8, -2, 4, 4, 2}, psycheBucket: psycheBucketGaming},
		AppCategoryVideo:       {maleBias: 0.0, ageWeights: [6]float64{0.10, 0.26, 0.32, 0.18, 0.09, 0.05}, occWeights: map[string]float64{"内容创作 / 新媒体": 1.2}, tierBoost: 0.05, techBoost: 0, interests: []string{"在线影音与流媒体"}, bigFive: [5]float64{6, -4, 6, 4, 0}, psycheBucket: psycheBucketLongMedia},
		AppCategorySocial:      {maleBias: -0.10, ageWeights: [6]float64{0.08, 0.26, 0.34, 0.18, 0.10, 0.04}, occWeights: map[string]float64{"互联网产品 / 职场白领": 1.0, "内容创作 / 新媒体": 1.0}, tierBoost: 0.05, techBoost: 0, interests: []string{"社交互动与圈层动态"}, bigFive: [5]float64{6, 0, 14, 8, 0}, psycheBucket: psycheBucketSocialIM},
		AppCategoryShopping:    {maleBias: -0.20, ageWeights: [6]float64{0.02, 0.16, 0.36, 0.26, 0.14, 0.06}, occWeights: map[string]float64{"居家生活 / 家庭采购": 2.0}, tierBoost: 0.1, techBoost: 0, interests: []string{"品质电商与日常消费"}, bigFive: [5]float64{2, 4, 4, 6, 2}, psycheBucket: psycheBucketHomeCare},
		AppCategoryMusic:       {maleBias: -0.05, ageWeights: [6]float64{0.12, 0.32, 0.36, 0.14, 0.04, 0.02}, tierBoost: 0.15, techBoost: 2, interests: []string{"流媒体音乐与白噪音伴学"}, bigFive: [5]float64{10, 4, 2, 8, 4}, psycheBucket: psycheBucketAestheticLife},
	}
)

type histAppAgg struct {
	appName  string
	category AppCategory
	fgMins   int
	bytes    int64
}

func matchAppSignalRule(appName string, cat AppCategory) *appSignalRule {
	if appName == "" || appName == defaultUnclassifiedWebsiteApp {
		return nil
	}
	nameLow := strings.ToLower(appName)
	for i := range appSignalMatrix {
		rule := &appSignalMatrix[i]
		for _, kw := range rule.keywords {
			if strings.Contains(nameLow, kw) {
				return rule
			}
		}
	}
	if fb, ok := categoryFallbackRules[cat]; ok {
		return fb
	}
	return nil
}

func computeDeepPersonaProfile(rep *DeviceProfileReport, digest *deviceHistDigest) {
	if rep == nil {
		return
	}
	fg := rep.TotalForegroundMinutes
	var histFg, histDays int
	var histApps []histAppAgg
	if rep.Range != ProfileRange7d && digest != nil {
		histFg, histDays, histApps = digest.histFg, digest.histDaysWithFg, digest.histApps
	}
	if fg == 0 && histFg == 0 && isNonHumanDevice(rep) {
		rep.DeepPersona = buildNonHumanPersona(rep)
		return
	}

	blend := 0.0
	effectiveMinutes := fg
	historicalDaysUsed := 0
	if rep.Range != ProfileRange7d && histFg > 0 {
		if fg < 30 {
			blend = 0.80
		} else {
			blend = 0.35
		}
		effectiveMinutes = fg + int(math.Round(float64(histFg)*blend))
		historicalDaysUsed = histDays
	}

	quality, maxConf, sampleNote := classifySampleQuality(rep, effectiveMinutes)
	if !rep.summaryOnly && historicalDaysUsed > 0 && !rep.IsNatSubRouter {
		sampleNote = fmt.Sprintf("已融合近 %d 天历史基线（本周期 %d 分钟 + 历史等效 %d 分钟），跨零点画像连续不失真", historicalDaysUsed, fg, effectiveMinutes)
	}
	totalWeight, weights, matched := collectAppSignals(rep, histApps, blend)

	gender := inferGenderTrait(effectiveMinutes, totalWeight, matched, maxConf, rep.summaryOnly)
	age := inferAgeTrait(rep, effectiveMinutes, totalWeight, weights, matched, maxConf)
	occ := inferOccupationTrait(rep, effectiveMinutes, totalWeight, weights, matched, maxConf)
	personality := inferPersonality(rep, totalWeight, weights, maxConf)
	socio := inferSocioeconomic(rep, totalWeight, weights, occ.Label, maxConf)
	var interests []InterestAffinity
	if !rep.summaryOnly {
		interests = inferInterestsFromMatched(matched)
	}
	familyRole, lifeStage := inferFamilyAndLifeStage(rep, age.Label, occ.Label, socio.Tier)

	confOverall := int(math.Round(
		float64(occ.Confidence)*0.30 +
			float64(age.Confidence)*0.25 +
			float64(personality.Confidence)*0.20 +
			float64(socio.Confidence)*0.15 +
			float64(gender.Confidence)*0.10,
	))
	confOverall = min(95, max(20, confOverall))
	if quality == "insufficient" {
		confOverall = min(35, confOverall)
	} else if quality == "multi_user" {
		confOverall = min(48, confOverall)
	}

	dp := DeepPersonaProfile{
		DataQuality:        quality,
		SampleNote:         sampleNote,
		ConfidenceOverall:  confOverall,
		EffectiveMinutes:   effectiveMinutes,
		HistoricalDaysUsed: historicalDaysUsed,
		Gender:             gender,
		AgeBracket:         age,
		Occupation:         occ,
		FamilyRole:         familyRole,
		LifeStage:          lifeStage,
		Personality:        personality,
		Socioeconomic:      socio,
		Interests:          interests,
	}
	dp.Psychodynamics = inferPsychodynamicTriad(rep, &dp, matched, maxConf)
	if !rep.summaryOnly {
		dp.KeyTakeaways = buildDeepPersonaTakeaways(rep, &dp)
		dp.CareSuggestions = buildDeepPersonaCareSuggestions(rep, &dp)
		dp.BehaviorDossier = synthesizeBehaviorDossier(rep, &dp)
	}
	rep.DeepPersona = dp
}

func isNonHumanDevice(rep *DeviceProfileReport) bool {
	if rep.TotalForegroundMinutes > 0 || rep.IsNatSubRouter {
		return false
	}
	role := strings.ToLower(strings.TrimSpace(rep.DeviceRole))
	if role == "iot" || role == "router" {
		return true
	}
	osLow := strings.ToLower(rep.Fingerprint.OSFamily)
	if strings.Contains(osLow, "rtos") || strings.Contains(osLow, "embedded iot") || strings.Contains(osLow, "tvos") {
		return true
	}
	if len(rep.TopApps) == 0 {
		nameLow := strings.ToLower(rep.DeviceName)
		for _, kw := range []string{"purifier", "vacuum", "sensor", "plug", "aqara", "yeelight", "mijia", "tuya", "camera", "esp_", "synology", "nas", "appletv", "homepod", "printer", "roborock", "switchbot"} {
			if strings.Contains(nameLow, kw) {
				return true
			}
		}
		for _, sa := range rep.SystemApps {
			for _, iotApp := range []string{"小米 / 米家", "涂鸦智能", "智能家居云", "Home Assistant"} {
				if strings.Contains(sa.AppName, iotApp) {
					return true
				}
			}
		}
	}
	return false
}

func buildNonHumanPersona(rep *DeviceProfileReport) DeepPersonaProfile {
	vendor := cmp.Or(rep.Fingerprint.Vendor, "嵌入式")
	form := cmp.Or(rep.Fingerprint.FormFactor, "智能家居/基础设施终端")
	var care []DeviceProfileSuggestion
	if rep.Shadow.HighRiskFlows > 0 || rep.Shadow.PCDNFlows > 0 || rep.Shadow.OffScreenUploadBytes >= 10*1024*1024 {
		care = append(care, DeviceProfileSuggestion{
			ID: "care_iot_shadow", Action: "inspect_shadow", Title: "核查物联网节点异常外联",
			Detail: fmt.Sprintf("检测到 %d 条风险/可疑会话，建议进入「暗流与新现」检查固件外发行为", rep.Shadow.HighRiskFlows+rep.Shadow.SuspiciousFlows),
			Tone:   "warn",
		})
	}
	return DeepPersonaProfile{
		DataQuality:       "non_human",
		SampleNote:        "检测到纯后台心跳或物联网控制特征，无主动交互会话，已跳过自然人人口学推测",
		ConfidenceOverall: 95,
		EffectiveMinutes:  0,
		Gender:            ProfileTraitInference{Label: "非自然人终端", SubLabel: vendor + " · 硬件节点", Confidence: 95, Evidence: []string{"设备角色：" + cmp.Or(rep.DeviceRole, "iot"), "前景交互时长：0 分钟"}},
		AgeBracket:        ProfileTraitInference{Label: "自动化设备", SubLabel: "7×24 常驻", Confidence: 95, Evidence: []string{"仅含后台底座通信或传感器心跳"}},
		Occupation:        ProfileTraitInference{Label: "智能家居 / 基础设施", SubLabel: cmp.Or(rep.Fingerprint.FormFactor, "IoT 节点"), Confidence: 92, Evidence: []string{cmp.Or(rep.Fingerprint.OSFamily, "Embedded")}},
		FamilyRole:        "家庭基础设施节点",
		LifeStage:         "无人值守自动运行态",
		Personality:       PersonalityProfile{MBTITendency: "SYS · 自动化节点", Archetype: "静默硬件", Summary: "该终端仅承担物联网连接、监控或基础网络职责，不对应具体个人使用习惯。", BigFive: BigFiveScores{Stability: 95, Conscientiousness: 95}, Confidence: 90},
		Psychodynamics:    buildNonHumanPsychodynamics(rep),
		Socioeconomic: SocioeconomicProfile{
			Tier:            inferTierFromVendor(rep, 0.1),
			TechSavviness:   25,
			GlobalIndex:     int(math.Round(rep.ProxySharePct)),
			NightOwlIndex:   0,
			WorkLifeBalance: "全天候常驻运行",
			Confidence:      85,
		},
		KeyTakeaways: []string{
			fmt.Sprintf("硬件识别：%s（%s），当前周期仅存在后台协议心跳，不归属自然人画像", form, vendor),
			fmt.Sprintf("安全状态：出海流量占比 %.0f%%，后台保活 %d 分钟", rep.ProxySharePct, rep.TotalBackgroundMinutes),
		},
		CareSuggestions: care,
		BehaviorDossier: fmt.Sprintf("该节点识别为%s，运行期间无自然人主动前台操作，主要进行云端状态保活与基础设施通讯。", form),
	}
}

func classifySampleQuality(rep *DeviceProfileReport, fg int) (string, int, string) {
	if rep.IsNatSubRouter {
		return "multi_user", 45, "下级路由 NAT 汇聚流量反映多台设备混合特征，人口学指标仅作群体均值参考"
	}
	switch {
	case fg < 5:
		return "insufficient", 30, fmt.Sprintf("当前有效前台样本仅 %d 分钟，结论为弱先验估算，需积累更多活跃会话", fg)
	case fg < 30:
		return "low", 52, fmt.Sprintf("当前样本 %d 分钟（轻度采样），核心倾向已初现，建议结合 7 日均值观察", fg)
	case fg < 120:
		return "medium", 76, fmt.Sprintf("样本量充足（%d 分钟前台交互），结合生物钟与切换模式完成多维交叉印证", fg)
	default:
		return "high", 92, fmt.Sprintf("高置信深度样本（%d 分钟主动交互 + 生物钟节律），具备较高侧写辨识度", fg)
	}
}

func collectAppSignals(rep *DeviceProfileReport, histApps []histAppAgg, blend float64) (float64, map[*appSignalRule]float64, []matchedAppSignal) {
	weights := make(map[*appSignalRule]float64, min(16, len(rep.TopApps)+len(histApps)))
	byName := make(map[string]int, len(rep.TopApps)+len(histApps))
	matched := make([]matchedAppSignal, 0, len(rep.TopApps)+len(histApps))
	total := 0.0

	addSignal := func(name string, cat AppCategory, w, interestW float64) {
		if w <= 0 || name == "" || name == defaultUnclassifiedWebsiteApp {
			return
		}
		rule := matchAppSignalRule(name, cat)
		if rule != nil {
			weights[rule] += w
			total += w
		}
		if idx, exists := byName[name]; exists {
			matched[idx].weight += w
			matched[idx].interestW += interestW
			if matched[idx].rule == nil {
				matched[idx].rule = rule
			}
			return
		}
		byName[name] = len(matched)
		matched = append(matched, matchedAppSignal{
			appName:   name,
			category:  cat,
			weight:    w,
			interestW: interestW,
			rule:      rule,
		})
	}

	for _, a := range rep.TopApps {
		if a.AppName == "" || a.AppName == defaultUnclassifiedWebsiteApp {
			continue
		}
		w := float64(a.ForegroundMinutes)
		if w <= 0 {
			w = min(4.0, float64(a.UploadBytes+a.DownloadBytes)/(256*1024))
		}
		iw := max(1.0, float64(a.ForegroundMinutes)+float64(a.UploadBytes+a.DownloadBytes)/(1024*1024)*2)
		addSignal(a.AppName, a.Category, w, iw)
	}
	if blend > 0 && len(histApps) > 0 {
		for _, ha := range histApps {
			rawW := float64(ha.fgMins)
			if rawW <= 0 {
				rawW = min(4.0, float64(ha.bytes)/(256*1024))
			}
			w := rawW * blend
			iw := max(0.5, (float64(ha.fgMins)+float64(ha.bytes)/(1024*1024)*2)*blend)
			addSignal(ha.appName, ha.category, w, iw)
		}
	}
	if !rep.summaryOnly {
		slices.SortFunc(matched, func(a, b matchedAppSignal) int {
			return cmp.Or(cmp.Compare(b.weight, a.weight), cmp.Compare(a.appName, b.appName))
		})
	}
	return total, weights, matched
}

func inferGenderTrait(effectiveMins int, total float64, matched []matchedAppSignal, maxConf int, summaryOnly bool) ProfileTraitInference {
	if total <= 0 {
		if summaryOnly {
			return ProfileTraitInference{Label: "样本不足", Confidence: min(25, maxConf)}
		}
		return ProfileTraitInference{
			Label: "样本不足", SubLabel: "待积累特征应用", Confidence: min(25, maxConf),
			Candidates: []ProfileCandidate{{Label: "中性 / 未知", ProbabilityPct: 100}},
		}
	}
	var biasSum float64
	type hit struct {
		name string
		val  float64
	}
	var hits []hit
	for _, m := range matched {
		if m.rule != nil && m.rule.maleBias != 0 {
			w := max(1.0, m.weight)
			contrib := m.rule.maleBias * w
			biasSum += contrib
			if !summaryOnly {
				hits = append(hits, hit{name: m.appName, val: math.Abs(contrib)})
			}
		}
	}
	norm := math.Tanh(biasSum / max(24.0, total*0.55))
	maleP := math.Round((50+norm*38)*10) / 10
	femaleP := math.Round((100-maleP)*10) / 10
	label, sub := "中性均衡倾向", "偏泛大众应用组合"
	conf := 35 + int(math.Abs(norm)*45)
	if maleP >= 62 {
		label, sub = "偏男性倾向", "极客工具/硬核游戏/资讯特征"
	} else if femaleP >= 62 {
		label, sub = "偏女性倾向", "种草社交/品质电商/剧综特征"
	}
	if effectiveMins < 5 {
		conf = min(conf, 30)
	}
	conf = min(maxConf, max(20, conf))
	if summaryOnly {
		return ProfileTraitInference{Label: label, Confidence: conf}
	}
	slices.SortFunc(hits, func(a, b hit) int { return cmp.Compare(b.val, a.val) })
	var ev []string
	for _, h := range hits[:min(3, len(hits))] {
		ev = append(ev, h.name)
	}
	cands := []ProfileCandidate{{Label: "男性倾向", ProbabilityPct: maleP}, {Label: "女性倾向", ProbabilityPct: femaleP}}
	slices.SortFunc(cands, func(a, b ProfileCandidate) int { return cmp.Compare(b.ProbabilityPct, a.ProbabilityPct) })
	return ProfileTraitInference{Label: label, SubLabel: sub, Confidence: conf, Evidence: ev, Candidates: cands}
}

func parseHourFromClock(hhmm string) int {
	if len(hhmm) < 2 {
		return -1
	}
	if h, err := strconv.Atoi(hhmm[:2]); err == nil && h >= 0 && h < 24 {
		return h
	}
	return -1
}

func inferAgeTrait(rep *DeviceProfileReport, effectiveMins int, total float64, weights map[*appSignalRule]float64, matched []matchedAppSignal, maxConf int) ProfileTraitInference {
	var scores [6]float64
	if total <= 0 {
		return ProfileTraitInference{Label: "样本积累中", SubLabel: "暂无足够代际信号", Confidence: min(25, maxConf)}
	}
	for r, w := range weights {
		for idx := range 6 {
			scores[idx] += r.ageWeights[idx] * w
		}
	}
	var ev []string
	// 生物钟作息代际先验修正
	wakeH := parseHourFromClock(rep.Circadian.WakeTime)
	if wakeH >= 4 && wakeH <= 6 {
		scores[4] += total * 0.16
		scores[5] += total * 0.24
		if !rep.summaryOnly {
			ev = append(ev, fmt.Sprintf("早起作息 (%s 首次亮屏)", rep.Circadian.WakeTime))
		}
	} else if rep.Circadian.NightMinutes >= 15 {
		scores[1] += total * 0.18
		scores[2] += total * 0.15
		if !rep.summaryOnly {
			ev = append(ev, fmt.Sprintf("夜间高活跃 (%d 分钟)", rep.Circadian.NightMinutes))
		}
	}
	if rep.ProxySharePct >= 40 {
		scores[1] += total * 0.10
		scores[2] += total * 0.16
		if !rep.summaryOnly {
			ev = append(ev, fmt.Sprintf("跨境/国际信息流占比 %.0f%%", rep.ProxySharePct))
		}
	}
	sum := 0.0
	for _, s := range scores {
		sum += s
	}
	if sum <= 0 {
		scores[2] = 1
		sum = 1
	}
	type ageItem struct {
		idx int
		pct float64
	}
	var items [6]ageItem
	for i := range 6 {
		items[i] = ageItem{idx: i, pct: math.Round((scores[i]/sum)*1000) / 10}
	}
	slices.SortFunc(items[:], func(a, b ageItem) int { return cmp.Compare(b.pct, a.pct) })
	top := items[0]
	conf := min(maxConf, max(25, 32+int(top.pct*0.95)))
	if effectiveMins < 5 {
		conf = min(conf, 30)
	}
	if rep.summaryOnly {
		return ProfileTraitInference{Label: ageBrackets[top.idx].label, Confidence: conf}
	}
	for i := 0; i < min(2, len(matched)); i++ {
		ev = append(ev, matched[i].appName)
	}
	cands := make([]ProfileCandidate, 3)
	for i := range 3 {
		cands[i] = ProfileCandidate{Label: ageBrackets[items[i].idx].label, ProbabilityPct: items[i].pct}
	}
	return ProfileTraitInference{
		Label:      ageBrackets[top.idx].label,
		SubLabel:   ageBrackets[top.idx].sub,
		Confidence: conf,
		Evidence:   ev,
		Candidates: cands,
	}
}

func inferOccupationTrait(rep *DeviceProfileReport, effectiveMins int, total float64, weights map[*appSignalRule]float64, matched []matchedAppSignal, maxConf int) ProfileTraitInference {
	occScores := make(map[string]float64, 8)
	for r, w := range weights {
		for occ, weight := range r.occWeights {
			occScores[occ] += w * weight
		}
	}
	if rep.ProxySharePct >= 45 && total > 0 {
		occScores["跨境 / 国际商务"] += total * 0.55
		occScores["软件工程 / AI 研发"] += total * 0.25
	}
	if rep.Attention.FocusScore >= 70 && total > 0 {
		occScores["软件工程 / AI 研发"] += total * 0.20
		occScores["AI 前沿探索 / 科研"] += total * 0.20
	}
	if len(occScores) == 0 {
		return ProfileTraitInference{Label: "泛综合用户", SubLabel: "生活娱乐混合轨迹", Confidence: min(30, maxConf)}
	}
	type kv struct {
		k string
		v float64
	}
	list := make([]kv, 0, len(occScores))
	var sum float64
	for k, v := range occScores {
		if v > 0 {
			list = append(list, kv{k, v})
			sum += v
		}
	}
	slices.SortFunc(list, func(a, b kv) int { return cmp.Or(cmp.Compare(b.v, a.v), cmp.Compare(a.k, b.k)) })
	top := list[0]
	topShare := (top.v / sum) * 100
	conf := min(maxConf, max(28, 30+int(topShare*0.75)))
	if effectiveMins < 5 {
		conf = min(conf, 30)
	}
	if rep.summaryOnly {
		return ProfileTraitInference{Label: top.k, Confidence: conf}
	}
	cands := make([]ProfileCandidate, 0, min(3, len(list)))
	for i := 0; i < min(3, len(list)); i++ {
		cands = append(cands, ProfileCandidate{Label: list[i].k, ProbabilityPct: math.Round((list[i].v/sum)*1000) / 10})
	}
	ev := make([]string, 0, min(3, len(matched)))
	for i := 0; i < min(3, len(matched)); i++ {
		ev = append(ev, matched[i].appName)
	}
	return ProfileTraitInference{Label: top.k, SubLabel: occDescriptions[top.k], Confidence: conf, Evidence: ev, Candidates: cands}
}

func inferPersonality(rep *DeviceProfileReport, total float64, weights map[*appSignalRule]float64, maxConf int) PersonalityProfile {
	o, c, e, a, s := 50.0, 50.0, 48.0, 52.0, 54.0
	if total > 0 {
		for r, w := range weights {
			ratio := w / total
			o += r.bigFive[0] * ratio * 1.4
			c += r.bigFive[1] * ratio * 1.4
			e += r.bigFive[2] * ratio * 1.4
			a += r.bigFive[3] * ratio * 1.4
			s += r.bigFive[4] * ratio * 1.4
		}
	}
	// 结合行为专注度、切屏率与生物钟规律性
	c += float64(rep.Circadian.RegularityScore-55) * 0.35
	c += float64(rep.Attention.FocusScore-55) * 0.25
	o += min(18, rep.ProxySharePct*0.22)
	e -= min(14, float64(max(0, rep.Attention.FocusScore-65))*0.35)
	s += float64(rep.Circadian.RegularityScore-50)*0.28 - min(18, float64(rep.Circadian.NightMinutes)*0.45)

	clamp := func(v float64) int { return min(98, max(12, int(math.Round(v)))) }
	bf := BigFiveScores{
		Openness:          clamp(o),
		Conscientiousness: clamp(c),
		Extraversion:      clamp(e),
		Agreeableness:     clamp(a),
		Stability:         clamp(s),
	}

	var mbti [4]byte
	if bf.Extraversion >= 55 {
		mbti[0] = 'E'
	} else {
		mbti[0] = 'I'
	}
	if bf.Openness >= 58 {
		mbti[1] = 'N'
	} else {
		mbti[1] = 'S'
	}
	if rep.Radar.TechAI >= 30 || bf.Openness-bf.Agreeableness >= 12 {
		mbti[2] = 'T'
	} else {
		mbti[2] = 'F'
	}
	if bf.Conscientiousness >= 56 && rep.Attention.SwitchingPerHour < 18 {
		mbti[3] = 'J'
	} else {
		mbti[3] = 'P'
	}
	code := string(mbti[:])
	meta := mbtiArchetypes[code]
	if rep.summaryOnly {
		return PersonalityProfile{
			MBTITendency: code + " · " + meta.archetype,
			Archetype:    meta.archetype,
			BigFive:      bf,
			Confidence:   min(maxConf, max(25, maxConf-8)),
		}
	}
	var ev []string
	if rep.Attention.StyleLabel != "" {
		ev = append(ev, fmt.Sprintf("注意力：%s (%d/100)", rep.Attention.StyleLabel, rep.Attention.FocusScore))
	}
	if rep.Circadian.RoutineLabel != "" {
		ev = append(ev, fmt.Sprintf("节律：%s (%d/100)", rep.Circadian.RoutineLabel, rep.Circadian.RegularityScore))
	}
	return PersonalityProfile{
		MBTITendency: code + " · " + meta.archetype,
		Archetype:    meta.archetype,
		Summary:      meta.summary + "（由网络交互节奏推演的行为特征映射，非临床心理测评）",
		BigFive:      bf,
		Confidence:   min(maxConf, max(25, maxConf-8)),
		Evidence:     ev,
	}
}

func inferTierFromVendor(rep *DeviceProfileReport, tierScore float64) string {
	v := strings.ToLower(rep.Fingerprint.Vendor)
	if v == "apple" && tierScore >= 0.25 {
		return "旗舰高净值生态"
	}
	switch {
	case v == "apple" || tierScore >= 0.35:
		return "品质中产生态"
	case tierScore <= -0.15:
		return "性价比务实导向"
	default:
		return "大众主流实用"
	}
}

func inferSocioeconomic(rep *DeviceProfileReport, total float64, weights map[*appSignalRule]float64, occLabel string, maxConf int) SocioeconomicProfile {
	var tierSum, techBoost float64
	if total > 0 {
		for r, w := range weights {
			ratio := w / total
			tierSum += r.tierBoost * ratio
			techBoost += r.techBoost * ratio
		}
	}
	tech := int(math.Round(min(99, max(10, float64(rep.Radar.TechAI)*0.55+techBoost*1.6+rep.ProxySharePct*0.25))))
	global := int(math.Round(min(100, rep.ProxySharePct)))
	night := int(math.Round(min(100, float64(rep.Circadian.NightMinutes)*2.2)))

	wlb := "工作/生活切换均衡"
	switch {
	case rep.Circadian.WeekendShiftPct >= 45:
		wlb = "工作日克制 · 周末娱乐明显放量"
	case rep.Circadian.NightMinutes >= 25 && strings.Contains(occLabel, "工程"):
		wlb = "高强度研发 · 存在深夜加班/探索"
	case rep.Circadian.RegularityScore >= 75:
		wlb = "节律严谨 · 日常切换高度有序"
	}
	var ev []string
	if !rep.summaryOnly {
		if rep.Fingerprint.Vendor != "" && rep.Fingerprint.Vendor != "未知厂商" {
			ev = append(ev, "终端生态："+rep.Fingerprint.Vendor)
		}
		ev = append(ev, fmt.Sprintf("出海信息流占比 %.0f%%", rep.ProxySharePct))
	}
	return SocioeconomicProfile{
		Tier:            inferTierFromVendor(rep, tierSum),
		TechSavviness:   tech,
		GlobalIndex:     global,
		NightOwlIndex:   night,
		WorkLifeBalance: wlb,
		Confidence:      min(maxConf, max(28, maxConf-5)),
		Evidence:        ev,
	}
}

func inferInterestsFromMatched(matched []matchedAppSignal) []InterestAffinity {
	topicScore := make(map[string]float64, 8)
	topicApps := make(map[string][]string, 8)
	for _, m := range matched {
		if m.rule == nil || len(m.rule.interests) == 0 {
			continue
		}
		for _, topic := range m.rule.interests {
			topicScore[topic] += m.interestW
			if !slices.Contains(topicApps[topic], m.appName) {
				topicApps[topic] = append(topicApps[topic], m.appName)
			}
		}
	}
	if len(topicScore) == 0 {
		return nil
	}
	type item struct {
		topic string
		raw   float64
	}
	items := make([]item, 0, len(topicScore))
	maxRaw := 1.0
	for k, v := range topicScore {
		items = append(items, item{k, v})
		maxRaw = max(maxRaw, v)
	}
	slices.SortFunc(items, func(a, b item) int { return cmp.Or(cmp.Compare(b.raw, a.raw), cmp.Compare(a.topic, b.topic)) })
	out := make([]InterestAffinity, 0, min(6, len(items)))
	for i := 0; i < min(6, len(items)); i++ {
		sc := min(99, max(25, int(math.Round((items[i].raw/maxRaw)*95))))
		out = append(out, InterestAffinity{Topic: items[i].topic, Score: sc, Evidence: strings.Join(topicApps[items[i].topic], "、")})
	}
	return out
}

func inferFamilyAndLifeStage(rep *DeviceProfileReport, ageLabel, occLabel, tier string) (string, string) {
	if rep.IsNatSubRouter {
		return "跨房间/子网多端出口", "家庭汇聚网络"
	}
	switch {
	case strings.Contains(ageLabel, "55+") || strings.Contains(ageLabel, "45–54"):
		return "长辈 / 家庭资深成员", "银发居家或成熟稳健期"
	case strings.Contains(ageLabel, "13–18"):
		return "青少年学生", "中学成长期（建议关注深夜与游戏时长）"
	case strings.Contains(ageLabel, "18–24") && strings.Contains(occLabel, "学生"):
		return "青年大学生 / 年轻成员", "高校求学与独立探索期"
	case strings.Contains(occLabel, "居家生活"):
		return "家庭生活采购决策者", "注重居家品质与日常实用"
	case strings.Contains(occLabel, "工程") || strings.Contains(occLabel, "金融") || strings.Contains(occLabel, "商务"):
		return "家庭技术与经济核心成员", fmt.Sprintf("职业上升期 · %s", tier)
	default:
		return "独立高频个人终端", "都市日常活跃阶段"
	}
}

func buildDeepPersonaTakeaways(rep *DeviceProfileReport, dp *DeepPersonaProfile) []string {
	out := make([]string, 0, 4)
	switch dp.DataQuality {
	case "insufficient":
		out = append(out, fmt.Sprintf("样本积累中：当前有效交互 %d 分钟（综合置信度 %d%%），建议持续使用满 30 分钟后复看侧写", dp.EffectiveMinutes, dp.ConfidenceOverall))
	case "multi_user":
		out = append(out, fmt.Sprintf("群体出口：下级 NAT 路由汇聚多端流量，整体呈现「%s」与「%s」倾向", dp.Occupation.Label, dp.Personality.MBTITendency))
	default:
		out = append(out, fmt.Sprintf("核心画像：%s · %s，行为偏向「%s」（综合置信 %d%%）", dp.AgeBracket.Label, dp.Occupation.Label, dp.Personality.MBTITendency, dp.ConfidenceOverall))
	}
	switch {
	case rep.Circadian.NightMinutes >= 15:
		out = append(out, fmt.Sprintf("作息关注：凌晨 01:00–05:59 累计活跃 %d 分钟，属「%s」，专注度 %d/100", rep.Circadian.NightMinutes, cmp.Or(rep.Circadian.RoutineLabel, "夜间活跃型"), rep.Attention.FocusScore))
	case dp.HistoricalDaysUsed > 0:
		out = append(out, fmt.Sprintf("历史基线融合：已叠加近 %d 天行为基线（等效 %d 分钟），跨零点依然保持画像稳定", dp.HistoricalDaysUsed, dp.EffectiveMinutes))
	case rep.Circadian.WakeTime != "":
		wakePart := rep.Circadian.WakeTime
		if rep.Circadian.WakeApp != "" {
			wakePart += "（" + rep.Circadian.WakeApp + "）"
		}
		out = append(out, fmt.Sprintf("作息与专注：首亮 %s · 专注度 %d/100（%s）", wakePart, rep.Attention.FocusScore, cmp.Or(rep.Attention.StyleLabel, "均衡切换型")))
	}
	if len(dp.Interests) > 0 {
		topics := dp.Interests[0].Topic
		if len(dp.Interests) > 1 {
			topics += "、" + dp.Interests[1].Topic
		}
		out = append(out, fmt.Sprintf("兴趣与生态：高频聚焦「%s」，数字技术深度 %d/100 · 出海占比 %.0f%%", topics, dp.Socioeconomic.TechSavviness, rep.ProxySharePct))
	}
	if rep.Shadow.HighRiskFlows > 0 || rep.Shadow.PCDNFlows > 0 {
		out = append(out, fmt.Sprintf("暗流提示：检测到 %d 条高危/可疑流（PCDN %d 条），建议优先排查后台通信", rep.Shadow.HighRiskFlows+rep.Shadow.SuspiciousFlows, rep.Shadow.PCDNFlows))
	} else if dp.Psychodynamics.CoreTemperament != "" && len(out) < 4 {
		out = append(out, fmt.Sprintf("深层性格底色：%s（荣格主导原型：%s）", dp.Psychodynamics.CoreTemperament, dp.Psychodynamics.Jungian.PrimaryArchetype))
	}
	return out
}

func buildDeepPersonaCareSuggestions(rep *DeviceProfileReport, dp *DeepPersonaProfile) []DeviceProfileSuggestion {
	out := make([]DeviceProfileSuggestion, 0, 4)
	if rep.Circadian.NightMinutes >= 15 {
		out = append(out, DeviceProfileSuggestion{
			ID: "care_night_owl", Action: "inspect_timeline", Title: "定位凌晨活跃波峰",
			Detail: fmt.Sprintf("凌晨 01:00–05:59 活跃 %d 分钟，一键跳转今日 24h 时间轴查看深夜主力应用", rep.Circadian.NightMinutes),
			Tone:   "warn",
		})
	}
	if rep.Shadow.HighRiskFlows > 0 || rep.Shadow.PCDNFlows > 0 || rep.Shadow.OffScreenUploadBytes >= 10*1024*1024 {
		out = append(out, DeviceProfileSuggestion{
			ID: "care_shadow_audit", Action: "inspect_shadow", Title: "核查暗流与后台外发",
			Detail: fmt.Sprintf("存在 %d 条高危/可疑流或较多息屏上传，建议进入「暗流与新现」核实目标", rep.Shadow.HighRiskFlows+rep.Shadow.SuspiciousFlows),
			Tone:   "warn",
		})
	}
	for _, a := range rep.TopApps {
		if a.AppName == defaultUnclassifiedWebsiteApp && len(a.Targets) > 0 && a.Targets[0].Target != "" {
			out = append(out, DeviceProfileSuggestion{
				ID: "care_classify_unknown", Action: "classify_domain", Title: "归类未识别高频域名",
				Detail: fmt.Sprintf("将 %s 归类至自定义应用词典后，可进一步提升人口学与兴趣侧写精度", a.Targets[0].Target),
				Target: a.Targets[0].Target, Tone: "accent",
			})
			break
		}
	}
	if len(out) < 3 {
		for _, a := range rep.TopApps {
			if a.AppName == "" || a.AppName == defaultUnclassifiedWebsiteApp || a.IsInfra {
				continue
			}
			var tgt string
			if len(a.CatalogSuffixes) > 0 {
				tgt = a.CatalogSuffixes[0]
			} else if len(a.SampleTargets) > 0 {
				tgt = a.SampleTargets[0]
			}
			if tgt != "" && (a.ProxySharePct >= 40 || a.Category == AppCategoryAIDev) {
				out = append(out, DeviceProfileSuggestion{
					ID: "care_route_top_app", Action: "route_app", Title: fmt.Sprintf("固定「%s」分流出口", a.AppName),
					Detail: fmt.Sprintf("为核心高频应用（%s）绑定固定节点或直连，降低切换波动", tgt),
					Target: tgt, AppName: a.AppName, Tone: "accent",
				})
				break
			}
		}
	}
	if len(out) < 4 && dp.DataQuality != "non_human" {
		out = append(out, DeviceProfileSuggestion{
			ID: "care_open_psyche", Action: "open_psyche", Title: "深入三流派性格剖析",
			Detail: fmt.Sprintf("查看精神分析、荣格八维认知栈（%s）与阿德勒人生课题完整证据", strings.Join(dp.Psychodynamics.Jungian.FunctionStack, "→")),
			Tone:   "ok",
		})
	}
	return out
}

func synthesizeBehaviorDossier(rep *DeviceProfileReport, dp *DeepPersonaProfile) string {
	if dp.DataQuality == "insufficient" {
		return "当前周期主动交互样本过少，暂以设备指纹与后台连接特征观察为主，建议连续采集 30 分钟以上后查看深度侧写。"
	}
	if dp.DataQuality == "multi_user" {
		return fmt.Sprintf("该设备为下级路由 NAT 汇总出口，聚合偏好呈现「%s」与「%s」特征，适合从全家/子网集体角度参考用网分布。", dp.Occupation.Label, dp.Personality.Archetype)
	}
	topInterests := make([]string, 0, min(2, len(dp.Interests)))
	for i := 0; i < min(2, len(dp.Interests)); i++ {
		topInterests = append(topInterests, dp.Interests[i].Topic)
	}
	intPart := ""
	if len(topInterests) > 0 {
		intPart = "核心兴趣聚焦于" + strings.Join(topInterests, "与") + "，"
	}
	histPart := ""
	if dp.HistoricalDaysUsed > 0 {
		histPart = fmt.Sprintf("（融合近 %d 天基线）", dp.HistoricalDaysUsed)
	}
	return fmt.Sprintf("综合应用行为向量%s、%s生物钟节律与%s特征，终端使用者高度契合「%s / %s」画像（%s）。%s认知行为呈「%s」（%s），数字技术深度达 %d/100。",
		histPart,
		cmp.Or(rep.Circadian.RoutineLabel, "日常"),
		cmp.Or(dp.Socioeconomic.Tier, "通用生态"),
		dp.AgeBracket.Label,
		dp.Occupation.Label,
		dp.Gender.Label,
		intPart,
		dp.Personality.MBTITendency,
		cmp.Or(rep.Attention.StyleLabel, "均衡切换"),
		dp.Socioeconomic.TechSavviness,
	)
}
