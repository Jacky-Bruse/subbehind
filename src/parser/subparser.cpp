#include <string>
#include <map>

#include "utils/base64/base64.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/string.h"
#include "utils/string_hash.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "config/proxy.h"
#include "subparser.h"
#include "utils/logger.h"

using namespace rapidjson;
using namespace rapidjson_ext;
using namespace YAML;

string_array ss_ciphers = {
    "rc4-md5", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb", "aes-192-cfb",
    "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "camellia-128-cfb",
    "camellia-192-cfb", "camellia-256-cfb", "bf-cfb", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305", "salsa20", "chacha20", "chacha20-ietf", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "2022-blake3-chacha12-poly1305",
    "2022-blake3-chacha8-poly1305"
};
string_array ssr_ciphers = {
    "none", "table", "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "bf-cfb", "camellia-128-cfb",
    "camellia-192-cfb", "camellia-256-cfb", "cast5-cfb", "des-cfb", "idea-cfb", "rc2-cfb",
    "seed-cfb", "salsa20", "chacha20", "chacha20-ietf"
};

std::map<std::string, std::string> parsedMD5;
std::string modSSMD5 = "f7653207090ce3389115e9c88541afe0";

//remake from speedtestutil
std::string removeBrackets(const std::string& input) {
    std::string result = input;
    size_t left = result.find('[');
    size_t right = result.find(']');

    if (left != std::string::npos && right != std::string::npos && right > left) {
        result.erase(right, 1); // 删除 ']'
        result.erase(left, 1);  // 删除 '['
    }

    return result;
}

static std::string getCompactJsonString(const rapidjson::Value &value) {
    if (value.IsNull())
        return "";
    if (value.IsObject() || value.IsArray()) {
        rapidjson::StringBuffer buffer;
        rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
        value.Accept(writer);
        return buffer.GetString();
    }
    std::string output;
    value >> output;
    return output;
}

static std::string getJsonMemberPreserve(const rapidjson::Value &value, const std::string &member) {
    if (!value.IsObject() || !value.HasMember(member.data()))
        return "";
    return getCompactJsonString(value[member.data()]);
}

// Xray xmux 对象 → mihomo reuse-settings 对象（值统一为字符串，int 转字符串）
static rapidjson::Value xmuxToReuseSettings(const rapidjson::Value &xm,
                                            rapidjson::Document::AllocatorType &alloc) {
    static const struct { const char *xray; const char *mihomo; } xmuxMap[] = {
        {"maxConnections",  "max-connections"},
        {"maxConcurrency",  "max-concurrency"},
        {"cMaxReuseTimes",  "c-max-reuse-times"},
        {"hMaxRequestTimes","h-max-request-times"},
        {"hMaxReusableSecs","h-max-reusable-secs"},
        {"hKeepAlivePeriod","h-keep-alive-period"},
    };
    rapidjson::Value rsObj(rapidjson::kObjectType);
    for (const auto &f : xmuxMap) {
        std::string v;
        if (xm.HasMember(f.xray)) {
            if (xm[f.xray].IsString())
                v = xm[f.xray].GetString();
            else if (xm[f.xray].IsInt64())
                v = std::to_string(xm[f.xray].GetInt64());
        }
        if (!v.empty())
            rsObj.AddMember(rapidjson::Value(f.mihomo, alloc),
                            rapidjson::Value(v.c_str(), alloc), alloc);
    }
    return rsObj;
}

// Xray 侧的 null 与 mihomo 侧的"未设置"语义不同，不能合用一条规则：
// Xray 的 StreamConfig/SplitHTTPConfig 字段多为非指针类型，encoding/json 对 null
// 是 no-op，反序列化后得到零值（空串），之后由运行时各自回退（如 dialer 中
// Host 为空才取 tls.ServerName）——那是运行时回退，而非配置层继承。
// 而 mihomo 的 XHTTPDownloadSettings 全是指针字段，缺失才表示沿用主连接。
// 故此处：键缺失 → 不写（canonical 的"继承"）；键存在含 null → 写显式值（null 记零值）。
static void copyXrayScalar(const rapidjson::Value &src, const char *srcKey, const char *outKey,
                           rapidjson::Document &out, rapidjson::Document::AllocatorType &alloc) {
    if (!src.IsObject() || !src.HasMember(srcKey))
        return;
    const auto &v = src[srcKey];
    if (v.IsString())
        out.AddMember(rapidjson::Value(outKey, alloc), rapidjson::Value(v, alloc), alloc);
    else if (v.IsNull())
        out.AddMember(rapidjson::Value(outKey, alloc), rapidjson::Value("", alloc), alloc);
}

// Convert Xray downloadSettings JSON to Mihomo canonical JSON (Mihomo field names)
static std::string xrayDownloadToMihomoJson(const std::string &xray_json, bool *ok = nullptr) {
    if (ok)
        *ok = true;
    if (xray_json.empty())
        return "";
    rapidjson::Document d;
    d.Parse(xray_json.data());
    if (d.HasParseError() || !d.IsObject()) {
        // 坏 JSON 或非对象在 Xray 侧同样构建失败，不能静默当作"没有下行配置"
        if (ok)
            *ok = false;
        return "";
    }

    rapidjson::Document out;
    out.SetObject();
    auto &alloc = out.GetAllocator();

    copyXrayScalar(d, "address", "server", out, alloc);

    if (d.HasMember("port") && d["port"].IsInt())
        out.AddMember("port", d["port"].GetInt(), alloc);
    else if (d.HasMember("port") && d["port"].IsString()) {
        int p = to_int(GetMember(d, "port"), 0);
        if (p > 0) out.AddMember("port", p, alloc);
    }

    // mihomo 的 XHTTPDownloadSettings.TLS 是 *bool：缺失表示沿用上游，
    // 显式 false 才是"下行不加密"。security 存在即为显式声明。
    // Xray 的 security 缺失或为空串都明确表示无 TLS（StreamConfig.Build 的
    // `case "", "none"` 同一分支），不存在"未指定"。故无条件写出显式布尔，
    // 否则 mihomo 侧会把缺失当成"继承上游 TLS"。
    // Xray 的 StreamConfig.Build 用 strings.ToLower 判定，且未知值报
    // Unknown security；此处同样不区分大小写，未知值由调用方拒绝该节点。
    const std::string security = toLower(GetMember(d, "security"));
    // 注意 xtls 不在白名单：Xray 对它是 PrintRemovedFeatureError("Legacy XTLS")
    // 明确拒绝，而非"视为无 TLS"，降级成明文会带来安全影响
    if (!security.empty() && security != "none" && security != "tls" &&
        security != "reality") {
        // Xray 的 StreamConfig.Build 对未知 security 报 Unknown security 并拒绝
        // 构建，不能静默降级成明文
        if (ok)
            *ok = false;
        return "";
    }
    out.AddMember("tls", security == "tls" || security == "reality", alloc);

    const char *tlsKey = (security == "reality") ? "realitySettings" : "tlsSettings";
    if (d.HasMember(tlsKey) && d[tlsKey].IsObject()) {
        const auto &ts = d[tlsKey];
        copyXrayScalar(ts, "serverName", "servername", out, alloc);
        copyXrayScalar(ts, "fingerprint", "client-fingerprint", out, alloc);
        if (ts.HasMember("allowInsecure") && ts["allowInsecure"].IsBool())
            out.AddMember("skip-cert-verify", ts["allowInsecure"].GetBool(), alloc);
        if (ts.HasMember("alpn") && ts["alpn"].IsArray()) {
            rapidjson::Value alpnArr(rapidjson::kArrayType);
            // 逐元素校验：GetString() 内部只有 RAPIDJSON_ASSERT，release 构建下
            // 对非字符串元素是未定义行为，而订阅内容不可信
            for (const auto &a : ts["alpn"].GetArray()) {
                if (a.IsString())
                    alpnArr.PushBack(rapidjson::Value(a, alloc), alloc);
            }
            out.AddMember("alpn", alpnArr, alloc);
        }
        if (security == "reality") {
            // canonical 用嵌套对象表达 reality 三态，与 Clash 侧保持一致
            rapidjson::Value ro(rapidjson::kObjectType);
            std::string pbk = GetMember(ts, "publicKey");
            ro.AddMember("public-key", rapidjson::Value(pbk.c_str(), alloc), alloc);
            if (ts.HasMember("shortId")) {
                const auto &sidv = ts["shortId"];
                if (sidv.IsString())
                    ro.AddMember("short-id", rapidjson::Value(sidv, alloc), alloc);
                else if (sidv.IsNull())
                    ro.AddMember("short-id", rapidjson::Value("", alloc), alloc);
            }
            out.AddMember("reality-opts", ro, alloc);
        }
    }

    // xhttpSettings inside downloadSettings
    const char *xhttpKey = "xhttpSettings";
    if (d.HasMember(xhttpKey) && d[xhttpKey].IsObject()) {
        const auto &xs = d[xhttpKey];
        // 成员存在即为显式覆盖，含空串与 null（后者是 Xray 的零值）
        copyXrayScalar(xs, "path", "path", out, alloc);
        copyXrayScalar(xs, "host", "host", out, alloc);
        // headers 在 mihomo 侧是 *map，空对象表示清除继承，故存在即写出
        if (xs.HasMember("headers") && xs["headers"].IsObject())
            out.AddMember("headers", rapidjson::Value(xs["headers"], alloc), alloc);
        // noGRPCHeader/xPaddingBytes/scMaxEachPostBytes 不落 canonical：
        // mihomo 的 XHTTPDownloadSettings 没有这些字段，写出去也会被静默忽略

        // xmux → reuse-settings
        if (xs.HasMember("xmux") && xs["xmux"].IsObject()) {
            rapidjson::Value rsObj = xmuxToReuseSettings(xs["xmux"], alloc);
            if (!rsObj.ObjectEmpty())
                out.AddMember("reuse-settings", rsObj, alloc);
        }
    }

    if (out.ObjectEmpty())
        return "";

    rapidjson::StringBuffer buf;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buf);
    out.Accept(writer);
    return buf.GetString();
}

// 扁平 map 透传：标量按 true/false/整数/字符串启发式保型
// ponytail: 只处理一层标量 map；ech/shadow-tls/restls/jls-opts 均为扁平结构，
// 纯数字密码会被当成整数，mihomo 弱类型解码会转回字符串，无碍
static rapidjson::Value yamlFlatMapToJson(const Node &node, rapidjson::Document::AllocatorType &alloc) {
    rapidjson::Value obj(rapidjson::kObjectType);
    for (const auto &kv : node) {
        if (!kv.second.IsScalar())
            continue;
        std::string k = kv.first.as<std::string>();
        std::string v = kv.second.as<std::string>();
        rapidjson::Value key(k.c_str(), alloc);
        // 带引号的标量是用户明确的字符串意图，不能按形状猜类型：密码 "0123" 转成
        // 整数会丢前导零，"true" 转成布尔更会让 mihomo 的 decodeString 报
        // unconvertible type 而丢弃整个节点（它没有 bool→string 分支）。
        // yaml-cpp 对 plain 标量给 Tag "?"，单双引号均给 "!"。
        const bool quoted = kv.second.Tag() == "!";
        if (!quoted && (v == "true" || v == "false"))
            obj.AddMember(key, rapidjson::Value(v == "true"), alloc);
        else if (!quoted && !v.empty() && v.size() < 10 &&
                 v.find_first_not_of("0123456789") == std::string::npos)
            obj.AddMember(key, atoi(v.c_str()), alloc);
        else
            obj.AddMember(key, rapidjson::Value(v.c_str(), alloc), alloc);
    }
    return obj;
}

// name-cert-verify + ech/shadow-tls/restls/jls-opts → JSON object（主节点与 download-settings 共用）
static void addMihomoTlsOpts(const Node &node, rapidjson::Document &out,
                             rapidjson::Document::AllocatorType &alloc) {
    // 键存在即为显式覆盖（含空串），缺失才表示沿用上游
    if (node["name-cert-verify"].IsDefined() && !node["name-cert-verify"].IsNull()) {
        std::string ncv;
        node["name-cert-verify"] >>= ncv;
        out.AddMember("name-cert-verify", rapidjson::Value(ncv.c_str(), alloc), alloc);
    }
    for (const char *k : MIHOMO_TLS_OPT_KEYS) {
        // 这些在 download-settings 里是指针字段，空对象表示"清除继承"，
        // 因此存在即写出，不能因内容为空而退化成缺失
        if (node[k].IsDefined() && !node[k].IsNull() && node[k].IsMap())
            out.AddMember(rapidjson::Value(k, alloc), yamlFlatMapToJson(node[k], alloc), alloc);
    }
}

// Convert Clash YAML download-settings node to Mihomo canonical JSON.
// mihomo 的 XHTTPDownloadSettings 全是指针字段：键缺失=沿用主连接，键存在=覆盖
//（哪怕值为空串或空对象）。canonical JSON 以"成员是否存在"承载该语义，因此这里
// 一律按 IsDefined() 判定，不能用 !empty()——否则显式空会退化成缺失。
// YAML 的 null 视为未设置。
static std::string clashDownloadToMihomoJson(const Node &node) {
    if (!node.IsDefined() || !node.IsMap())
        return "";

    rapidjson::Document out;
    out.SetObject();
    auto &alloc = out.GetAllocator();

    auto present = [&node](const char *key) {
        return node[key].IsDefined() && !node[key].IsNull();
    };
    auto copyString = [&](const char *key) {
        if (!present(key))
            return;
        std::string v;
        node[key] >>= v;
        out.AddMember(rapidjson::Value(key, alloc), rapidjson::Value(v.c_str(), alloc), alloc);
    };
    auto copyBool = [&](const char *key) {
        if (present(key))
            out.AddMember(rapidjson::Value(key, alloc),
                          rapidjson::Value(safe_as<std::string>(node[key]) == "true"), alloc);
    };
    auto copyMap = [&](const char *key) {
        if (!present(key) || !node[key].IsMap())
            return;
        rapidjson::Value obj(rapidjson::kObjectType);
        for (const auto &kv : node[key]) {
            std::string k = kv.first.as<std::string>();
            std::string v = kv.second.as<std::string>();
            obj.AddMember(rapidjson::Value(k.c_str(), alloc),
                          rapidjson::Value(v.c_str(), alloc), alloc);
        }
        out.AddMember(rapidjson::Value(key, alloc), obj, alloc);
    };

    copyString("server");
    // 键存在即为显式覆盖，port: 0 也是显式值
    if (present("port"))
        out.AddMember("port", safe_as<int>(node["port"]), alloc);
    copyBool("tls");
    copyString("servername");

    if (present("alpn") && node["alpn"].IsSequence()) {
        rapidjson::Value alpnArr(rapidjson::kArrayType);
        for (const auto &a : node["alpn"])
            alpnArr.PushBack(rapidjson::Value(a.as<std::string>().c_str(), alloc), alloc);
        out.AddMember("alpn", alpnArr, alloc);
    }

    copyString("client-fingerprint");

    // reality-opts 用对象存在性区分三态：无=沿用主连接，空/空 public-key=清除
    // 继承（mihomo 的 RealityOptions.Parse 在 PublicKey 为空时返回 nil），有值=覆盖
    if (present("reality-opts") && node["reality-opts"].IsMap()) {
        rapidjson::Value ro(rapidjson::kObjectType);
        const auto &src = node["reality-opts"];
        for (const char *k : {"public-key", "short-id"}) {
            if (src[k].IsDefined() && !src[k].IsNull()) {
                std::string v;
                src[k] >>= v;
                ro.AddMember(rapidjson::Value(k, alloc), rapidjson::Value(v.c_str(), alloc), alloc);
            }
        }
        if (src["support-x25519mlkem768"].IsDefined() && !src["support-x25519mlkem768"].IsNull())
            ro.AddMember("support-x25519mlkem768",
                         rapidjson::Value(safe_as<std::string>(src["support-x25519mlkem768"]) == "true"), alloc);
        out.AddMember("reality-opts", ro, alloc);
    }

    copyString("path");
    copyString("host");
    copyMap("headers");

    if (present("reuse-settings") && node["reuse-settings"].IsMap()) {
        rapidjson::Value rsObj(rapidjson::kObjectType);
        const auto &rs = node["reuse-settings"];
        for (const char *k : {"max-connections", "max-concurrency", "c-max-reuse-times",
                              "h-max-request-times", "h-max-reusable-secs", "h-keep-alive-period"}) {
            if (rs[k].IsDefined() && !rs[k].IsNull()) {
                std::string val;
                rs[k] >>= val;
                rsObj.AddMember(rapidjson::Value(k, alloc), rapidjson::Value(val.c_str(), alloc), alloc);
            }
        }
        out.AddMember("reuse-settings", rsObj, alloc);
    }

    copyBool("skip-cert-verify");
    copyString("fingerprint");
    copyString("certificate");
    copyString("private-key");

    addMihomoTlsOpts(node, out, alloc);

    if (out.ObjectEmpty())
        return "";

    rapidjson::StringBuffer buf;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buf);
    out.Accept(writer);
    return buf.GetString();
}

// Xray 的 SplitHTTPConfig.Build()：只要 extra 这个键存在（json.RawMessage 非 nil，
// 含 null）就整体替换——把 extra 反序列化成新配置，再把外层 host/path/mode 覆盖
// 回去，其余外层字段一律忽略；extra 若非对象非 null 则 unmarshal 失败、拒绝构建。
// 这里一次性解出有效的 extra 与 downloadSettings，避免多处各自判断而产生优先级偏差。
struct XhttpEffective {
    std::string extra;             // 按 Xray 语义解析出的等价 extra
    std::string downloadSettings;  // 必须与 extra 同源
    bool valid = true;             // extra 非法时为 false，调用方应拒绝该节点
};

// 外层直写字段只认 Xray 当前的正式字段名（SplitHTTPConfig 的 json tag），
// 去掉 host/path/mode/extra/downloadSettings 这几个单独处理的键。
// 刻意不含 sessionPlacement/sessionKey：那是 mihomo 链接转换器的兼容别名，
// Xray 自身会忽略，不能借它在 Xray JSON 路径上激活本不生效的配置。
static const char *XRAY_XHTTP_DIRECT_KEYS[] = {
    "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader",
    "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionIDPlacement",
    "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey",
    "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader",
    "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts",
    "scStreamUpServerSecs", "serverMaxHeaderBytes", "xmux"};

static XhttpEffective resolveXhttpSettings(const rapidjson::Value &xs) {
    XhttpEffective eff;
    if (!xs.IsObject()) {
        // Xray 对非对象的 xhttpSettings 同样反序列化失败
        eff.valid = false;
        return eff;
    }

    if (xs.HasMember("extra")) {
        const auto &ex = xs["extra"];
        if (ex.IsObject()) {
            // 旧的 session 别名对当前 Xray 是无效未知字段，剔除后再保存：
            // 否则原样带进链接会被 mihomo 的兼容分支重新激活
            rapidjson::Document cleaned;
            cleaned.CopyFrom(ex, cleaned.GetAllocator());
            for (const char *legacy : {"sessionPlacement", "sessionKey"}) {
                while (cleaned.HasMember(legacy))
                    cleaned.RemoveMember(legacy);
            }
            eff.extra = getCompactJsonString(cleaned);
            eff.downloadSettings = getJsonMemberPreserve(ex, "downloadSettings");
        } else if (!ex.IsNull()) {
            // 非对象非 null：Xray 会报 Failed to unmarshal "extra"
            eff.valid = false;
        }
        // null 等价于替换成空配置：extra 与 downloadSettings 都留空
        return eff;
    }

    rapidjson::Document merged;
    merged.SetObject();
    auto &alloc = merged.GetAllocator();
    for (const char *k : XRAY_XHTTP_DIRECT_KEYS) {
        if (xs.HasMember(k))
            merged.AddMember(rapidjson::Value(k, alloc), rapidjson::Value(xs[k], alloc), alloc);
    }
    if (!merged.ObjectEmpty()) {
        rapidjson::StringBuffer buf;
        rapidjson::Writer<rapidjson::StringBuffer> w(buf);
        merged.Accept(w);
        eff.extra = buf.GetString();
    }
    eff.downloadSettings = getJsonMemberPreserve(xs, "downloadSettings");
    return eff;
}

// allowLegacySessionAliases：仅 VLESS URI 来源为 true。mihomo 的链接转换器兼容
// sessionPlacement/sessionKey 两个旧名，而 Xray 的 SplitHTTPConfig 只认
// sessionIDPlacement/sessionIDKey，会把旧名当未知字段忽略——按来源隔离才能既保住
// 旧链接兼容，又不凭空放大 Xray 配置的语义。
static bool assignXhttpFields(Proxy &node, const std::string &mode, const std::string &extra,
                              const std::string &download_settings,
                              bool allowLegacySessionAliases = false) {
    node.XhttpMode = mode;
    node.XhttpExtra = extra;
    // extra 内一旦出现 downloadSettings 成员（哪怕是 null）即视为已表态，
    // 旧的顶层参数只在它完全不存在时才作为兼容路径生效
    bool nestedDownloadSeen = false;
    if (!extra.empty()) {
        rapidjson::Document d;
        d.Parse(extra.data());
        // 用三参数重载：键缺失时 GetMember 返回空串，直接赋值会清掉调用方已设的值
        if (!d.HasParseError() && d.IsObject()) {
            GetMember(d, "xPaddingBytes", node.XhttpPaddingBytes);
            if (d.HasMember("noGRPCHeader") && d["noGRPCHeader"].IsBool())
                node.XhttpNoGrpcHeader = d["noGRPCHeader"].GetBool();
            // Xray 的正式位置就是 SplitHTTPConfig.DownloadSettings，即 extra 内。
            // 旧的顶层参数仅作兼容，两者同时存在时以 extra 为准。
            if (d.HasMember("downloadSettings")) {
                const auto &nds = d["downloadSettings"];
                if (nds.IsObject()) {
                    node.XhttpDownloadSettings = getCompactJsonString(nds);
                    bool nestedOk = true;
                    node.XhttpDownload = xrayDownloadToMihomoJson(node.XhttpDownloadSettings, &nestedOk);
                    if (!nestedOk)
                        return false;
                } else if (!nds.IsNull()) {
                    // 既非对象也非 null：Xray 侧同样无法构建
                    return false;
                }
                // nested 存在即已表态（null 表示明确没有下行），不再回退旧顶层参数
                nestedDownloadSeen = true;
            }
            if (d.HasMember("headers") && d["headers"].IsObject() && !d["headers"].ObjectEmpty()) {
                rapidjson::StringBuffer hbuf;
                rapidjson::Writer<rapidjson::StringBuffer> hw(hbuf);
                d["headers"].Accept(hw);
                node.XhttpHeaders = hbuf.GetString();
            }
            // scMaxEachPostBytes / xmux → 顶层 sc-max-each-post-bytes / reuse-settings，
            // 使 clash 导出不再依赖 extra 原样保留
            if (d.HasMember("scMaxEachPostBytes")) {
                if (d["scMaxEachPostBytes"].IsInt64())
                    node.XhttpScMaxEachPostBytes = std::to_string(d["scMaxEachPostBytes"].GetInt64());
                else if (d["scMaxEachPostBytes"].IsString() && d["scMaxEachPostBytes"].GetStringLength() > 0)
                    node.XhttpScMaxEachPostBytes = d["scMaxEachPostBytes"].GetString();
            }
            if (d.HasMember("xmux") && d["xmux"].IsObject()) {
                rapidjson::Document rs;
                rs.SetObject();
                rapidjson::Value rsObj = xmuxToReuseSettings(d["xmux"], rs.GetAllocator());
                if (!rsObj.ObjectEmpty()) {
                    rapidjson::StringBuffer rbuf;
                    rapidjson::Writer<rapidjson::StringBuffer> rw(rbuf);
                    rsObj.Accept(rw);
                    node.XhttpReuseSettings = rbuf.GetString();
                }
            }
            // Xray extra 驼峰字段 → clash 文档键（bool 保持布尔，数值转字符串）
            rapidjson::Document co;
            co.SetObject();
            auto &ca = co.GetAllocator();
            for (const auto &f : XHTTP_DOC_FIELDS) {
                // mihomo 的 parseXHTTPExtra 接受两个旧别名，此处一并兼容
                const char *key = f.xray;
                if (!d.HasMember(key)) {
                    if (!allowLegacySessionAliases)
                        continue;
                    const std::string alias = std::string(f.xray) == "sessionIDPlacement"
                                                  ? "sessionPlacement"
                                                  : (std::string(f.xray) == "sessionIDKey" ? "sessionKey" : "");
                    if (alias.empty() || !d.HasMember(alias.c_str()))
                        continue;
                    key = d.FindMember(alias.c_str())->name.GetString();
                }
                const auto &v = d[key];
                if (f.type == XhttpFieldType::Bool && v.IsBool())
                    co.AddMember(rapidjson::Value(f.mihomo, ca), rapidjson::Value(v.GetBool()), ca);
                else if (v.IsString() && v.GetStringLength() > 0)
                    co.AddMember(rapidjson::Value(f.mihomo, ca),
                                 rapidjson::Value(v.GetString(), ca), ca);
                else if (v.IsInt64())
                    co.AddMember(rapidjson::Value(f.mihomo, ca),
                                 rapidjson::Value(std::to_string(v.GetInt64()).c_str(), ca), ca);
            }
            if (!co.ObjectEmpty()) {
                rapidjson::StringBuffer cbuf;
                rapidjson::Writer<rapidjson::StringBuffer> cw(cbuf);
                co.Accept(cw);
                node.XhttpClashOpts = cbuf.GetString();
            }
        }
    }
    // extra.downloadSettings 是 Xray 的正式位置，若已从中取到就不再被旧的
    // 顶层参数覆盖；顶层仅作旧格式兼容
    if (!nestedDownloadSeen && !download_settings.empty()) {
        node.XhttpDownloadSettings = download_settings;
        bool dsOk = true;
        node.XhttpDownload = xrayDownloadToMihomoJson(download_settings, &dsOk);
        if (!dsOk)
            return false;
    }
    return true;
}

void extractRemark(std::string &link, std::string &remark) {
    string_size pos = link.rfind("#");
    if (pos != link.npos) {
        remark = urlDecode(link.substr(pos + 1));
        link.erase(pos);
    }

    pos = link.find("#");
    if (pos != link.npos) {
        link.erase(pos);
    }
}

// 链接 userinfo 按 RFC 3986 只做百分号解码；urlDecode 会把 '+' 当空格，密码里的 '+' 会被破坏
static std::string decodeUserinfo(const std::string &str) {
    return urlDecode(replaceAllDistinct(str, "+", "%2B"));
}

std::vector<std::string> getUrlAlpnList(const std::string &addition) {
    std::vector<std::string> result;
    std::string alpn = urlDecode(getUrlArg(addition, "alpn"));
    if (alpn.empty())
        return result;

    auto alpns = split(alpn, ",");
    for (auto &item: alpns) {
        item = trim(item);
        if (!item.empty())
            result.emplace_back(item);
    }
    return result;
}

std::string getUrlAlpn(const std::string &addition) {
    return join(getUrlAlpnList(addition), ",");
}

void commonConstruct(Proxy &node, ProxyType type, const std::string &group, const std::string &remarks,
                     const std::string &server, const std::string &port, const tribool &udp, const tribool &tfo,
                     const tribool &scv, const tribool &tls13, const std::string &underlying_proxy) {
    node.Type = type;
    node.Group = group;
    node.Remark = remarks;
    node.Hostname = removeBrackets(server);
    node.Port = to_int(port);
    node.UDP = udp;
    node.TCPFastOpen = tfo;
    node.AllowInsecure = scv;
    node.TLS13 = tls13;
    node.UnderlyingProxy = underlying_proxy;
}

void vmessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add,
                    const std::string &port, const std::string &type, const std::string &id, const std::string &aid,
                    const std::string &net, const std::string &cipher, const std::string &path, const std::string &host,
                    const std::string &edge, const std::string &tls, const std::string &sni,
                    const std::vector<std::string> &alpnList, tribool udp, tribool tfo,
                    tribool scv, tribool tls13, const std::string &underlying_proxy,
                    const std::string &client_fingerprint, tribool v2ray_http_upgrade,
                    uint32_t ws_max_early_data, const std::string &ws_early_data_header_name,
                    tribool v2ray_http_upgrade_fast_open, const std::string &ip_version) {
    commonConstruct(node, ProxyType::VMess, group, remarks, add, port, udp, tfo, scv, tls13, underlying_proxy);
    node.UserId = id.empty() ? "00000000-0000-0000-0000-000000000000" : id;
    node.AlterId = to_int(aid);
    node.EncryptMethod = cipher;
    node.TransferProtocol = net.empty() ? "tcp" : net;
    node.Edge = edge;
    node.ServerName = sni;
    node.AlpnList = alpnList;

    if (net == "quic") {
        node.QUICSecure = host;
        node.QUICSecret = path;
    } else {
        node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
        node.Path = path.empty() ? "/" : trim(path);
    }
    node.FakeType = type;
    node.TLSSecure = tls == "tls";
    // 新增 mihomo 参数
    node.ClientFingerprint = client_fingerprint;
    node.V2rayHttpUpgrade = v2ray_http_upgrade;
    node.WsMaxEarlyData = ws_max_early_data;
    node.WsEarlyDataHeaderName = ws_early_data_header_name;
    node.V2rayHttpUpgradeFastOpen = v2ray_http_upgrade_fast_open;
    node.IpVersion = ip_version;
}

void ssrConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                  const std::string &port, const std::string &protocol, const std::string &method,
                  const std::string &obfs, const std::string &password, const std::string &obfsparam,
                  const std::string &protoparam, tribool udp, tribool tfo, tribool scv,
                  const std::string &underlying_proxy) {
    commonConstruct(node, ProxyType::ShadowsocksR, group, remarks, server, port, udp, tfo, scv, tribool(),
                    underlying_proxy);
    node.Password = password;
    node.EncryptMethod = method;
    node.Protocol = protocol;
    node.ProtocolParam = protoparam;
    node.OBFS = obfs;
    node.OBFSParam = obfsparam;
}

void ssConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                 const std::string &port, const std::string &password, const std::string &method,
                 const std::string &plugin, const std::string &pluginopts, tribool udp, tribool tfo, tribool scv,
                 tribool tls13, const std::string &underlying_proxy,
                 tribool udp_over_tcp, uint32_t udp_over_tcp_version,
                 tribool smux_enabled, const std::string &smux_protocol,
                 uint32_t smux_max_connections, uint32_t smux_min_streams, uint32_t smux_max_streams,
                 tribool smux_padding, tribool smux_statistic, tribool smux_only_tcp) {
    commonConstruct(node, ProxyType::Shadowsocks, group, remarks, server, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Password = password;
    node.EncryptMethod = method;
    node.Plugin = plugin;
    node.PluginOption = pluginopts;
    // 新增 mihomo 参数
    node.UdpOverTcp = udp_over_tcp;
    node.UdpOverTcpVersion = udp_over_tcp_version;
    node.SmuxEnabled = smux_enabled;
    node.SmuxProtocol = smux_protocol;
    node.SmuxMaxConnections = smux_max_connections;
    node.SmuxMinStreams = smux_min_streams;
    node.SmuxMaxStreams = smux_max_streams;
    node.SmuxPadding = smux_padding;
    node.SmuxStatistic = smux_statistic;
    node.SmuxOnlyTcp = smux_only_tcp;
}

void socksConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                    const std::string &port, const std::string &username, const std::string &password, tribool udp,
                    tribool tfo, tribool scv, const std::string &underlying_proxy) {
    commonConstruct(node, ProxyType::SOCKS5, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
}

void httpConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                   const std::string &port, const std::string &username, const std::string &password, bool tls,
                   tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy) {
    commonConstruct(node, tls ? ProxyType::HTTPS : ProxyType::HTTP, group, remarks, server, port, tribool(), tfo, scv,
                    tls13, underlying_proxy);
    node.Username = username;
    node.Password = password;
    node.TLSSecure = tls;
}

void trojanConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                     const std::string &port, const std::string &password, const std::string &network,
                     const std::string &host, const std::string &path, const std::string &fp, const std::string &sni,
                     const std::vector<std::string> &alpnList,
                     bool tlssecure,
                     tribool udp, tribool tfo,
                     tribool scv, tribool tls13, const std::string &underlying_proxy,
                     const std::string &client_fingerprint, const std::string &ss_method,
                     const std::string &ss_password, const std::string &ip_version) {
    commonConstruct(node, ProxyType::Trojan, group, remarks, server, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Password = password;
    node.Host = host;
    node.TLSSecure = tlssecure;
    node.TransferProtocol = network.empty() ? "tcp" : network;
    node.Path = path;
    node.ServerName = sni;
    node.AlpnList = alpnList;
    // 新增 mihomo 参数
    node.ClientFingerprint = client_fingerprint.empty() ? fp : client_fingerprint;
    node.TrojanSsMethod = ss_method;
    node.TrojanSsPassword = ss_password;
    node.IpVersion = ip_version;
}

void snellConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                    const std::string &port, const std::string &password, const std::string &obfs,
                    const std::string &host, uint16_t version, tribool udp, tribool tfo, tribool scv,
                    const std::string &underlying_proxy) {
    commonConstruct(node, ProxyType::Snell, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.OBFS = obfs;
    node.Host = host;
    node.SnellVersion = version;
}

void wireguardConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                        const std::string &port, const std::string &selfIp, const std::string &selfIpv6,
                        const std::string &privKey, const std::string &pubKey, const std::string &psk,
                        const string_array &dns, const std::string &mtu, const std::string &keepalive,
                        const std::string &testUrl, const std::string &clientId, const tribool &udp,
                        const std::string &underlying_proxy) {
    commonConstruct(node, ProxyType::WireGuard, group, remarks, server, port, udp, tribool(), tribool(), tribool(),
                    underlying_proxy);
    node.SelfIP = selfIp;
    node.SelfIPv6 = selfIpv6;
    node.PrivateKey = privKey;
    node.PublicKey = pubKey;
    node.PreSharedKey = psk;
    node.DnsServers = dns;
    node.Mtu = to_int(mtu);
    node.KeepAlive = to_int(keepalive);
    node.TestUrl = testUrl;
    node.ClientId = clientId;
}

void hysteriaConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add,
                       const std::string &port, const std::string &type, const std::string &auth,
                       const std::string &auth_str,
                       const std::string &host, const std::string &up, const std::string &down, const std::string &alpn,
                       const std::string &obfsParam, const std::string &insecure, const std::string &ports,
                       const std::string &sni, tribool udp,
                       tribool tfo, tribool scv,
                       tribool tls13, const std::string &underlying_proxy,
                       const std::string &fingerprint, const std::string &ca, const std::string &ca_str,
                       uint32_t recv_window_conn, uint32_t recv_window,
                       tribool disable_mtu_discovery, const std::string &hop_interval, tribool fast_open) {
    commonConstruct(node, ProxyType::Hysteria, group, remarks, add, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Auth = auth;
    node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
    node.UpMbps = up;
    node.DownMbps = down;
    node.Up = up;
    node.Down = down;
    node.Alpn = alpn;
    node.OBFSParam = obfsParam;
    node.Insecure = insecure;
    node.FakeType = type;
    node.AuthStr = auth_str;
    node.Ports = ports;
    node.ServerName = sni;
    // 新增 mihomo 参数
    node.CertFingerprint = fingerprint;
    node.Ca = ca;
    node.CaStr = ca_str;
    node.RecvWindowConn = recv_window_conn;
    node.RecvWindow = recv_window;
    node.DisableMtuDiscovery = disable_mtu_discovery;
    node.HopInterval = hop_interval;
    node.FastOpen = fast_open;
}

void anyTlSConstruct(Proxy &node, const std::string &group, const std::string &remarks,
                     const std::string &port, const std::string &password,
                     const std::string &host, const std::vector<String> &AlpnList,
                     const std::string &fingerprint,
                     const std::string &sni, tribool udp,
                     tribool tfo, tribool scv,
                     tribool tls13, const std::string &underlying_proxy, uint16_t idleSessionCheckInterval,
                     uint16_t idleSessionTimeout, uint16_t minIdleSession) {
    commonConstruct(node, ProxyType::AnyTLS, group, remarks, host, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Host = trim(host);
    node.Password = password;
    node.AlpnList = AlpnList;
    node.SNI = sni;
    // AnyTLS 的这个参数是 uTLS 浏览器指纹；服务器证书指纹走 CertFingerprint。
    // 混存会让 Surge 导出把 "chrome" 写成 server-cert-fingerprint-sha256。
    node.ClientFingerprint = fingerprint;
    node.IdleSessionCheckInterval = idleSessionCheckInterval;
    node.IdleSessionTimeout = idleSessionTimeout;
    node.MinIdleSession = minIdleSession;
}

void mieruConstruct(Proxy &node, const std::string &group, const std::string &remarks,
                    const std::string &port, const std::string &password,
                    const std::string &host, const std::string &ports,
                    const std::string &username, const std::string &multiplexing,
                    const std::string &transfer_protocol, tribool udp,
                    tribool tfo, tribool scv,
                    tribool tls13, const std::string &underlying_proxy) {
    commonConstruct(node, ProxyType::Mieru, group, remarks, host, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Host = trim(host);
    node.Password = password;
    node.Ports = ports;
    node.TransferProtocol = transfer_protocol.empty() ? "TCP" : trim(transfer_protocol);
    node.Username = username;
    node.Multiplexing = multiplexing.empty() ? "MULTIPLEXING_LOW" : trim(multiplexing);
}

void vlessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add,
                    const std::string &port, const std::string &type, const std::string &id, const std::string &aid,
                    const std::string &net, const std::string &cipher, const std::string &flow, const std::string &mode,
                    const std::string &path, const std::string &host, const std::string &edge, const std::string &tls,
                    const std::string &pbk, const std::string &sid, const std::string &fp, const std::string &sni,
                    const std::vector<std::string> &alpnList, const std::string &packet_encoding,
                    tribool udp, tribool tfo,
                    tribool scv, tribool tls13, const std::string &underlying_proxy, tribool v2ray_http_upgrade,
                    const std::string &encryption, const std::string &ip_version, tribool xudp,
                    tribool packet_addr,
                    tribool ech_enable, const std::string &ech_config,
                    uint32_t ws_max_early_data, const std::string &ws_early_data_header_name,
                    tribool v2ray_http_upgrade_fast_open) {
    commonConstruct(node, ProxyType::VLESS, group, remarks, add, port, udp, tfo, scv, tls13, underlying_proxy);
    node.UserId = id.empty() ? "00000000-0000-0000-0000-000000000000" : id;
    node.AlterId = to_int(aid);
    node.EncryptMethod = cipher;
    node.TransferProtocol = net == "xhttp" ? "xhttp" : net.empty() ? "tcp" : type == "http" ? "http" : net;
    node.Edge = edge;
    node.Flow = flow;
    // 规范化 encryption：trim 空白，None/NONE 统一为 none
    std::string enc = trim(encryption);
    if (toLower(enc) == "none") enc = "none";
    node.Encryption = enc;
    node.FakeType = type;
    node.TLSSecure = tls == "tls" || tls == "xtls" || tls == "reality";
    node.PublicKey = pbk;
    node.ShortId = sid;
    // fp= 是 uTLS 浏览器指纹，只存 ClientFingerprint
    node.ClientFingerprint = fp;
    node.ServerName = sni;
    node.AlpnList = alpnList;
    node.PacketEncoding = packet_encoding;
    node.TLSStr = tls;
    // 新增 mihomo 参数
    node.IpVersion = ip_version;
    node.XUDP = xudp;
    node.PacketAddr = packet_addr;
    node.EchEnable = ech_enable;
    node.EchConfig = ech_config;
    node.WsMaxEarlyData = ws_max_early_data;
    node.WsEarlyDataHeaderName = ws_early_data_header_name;
    node.V2rayHttpUpgradeFastOpen = v2ray_http_upgrade_fast_open;
    switch (hash_(net)) {
        case "grpc"_hash:
            node.Host = host;
            node.GRPCMode = mode.empty() ? "gun" : mode;
            node.GRPCServiceName = path.empty() ? "/" : urlDecode(trim(path));
            break;
        case "quic"_hash:
            node.Host = host;
            node.QUICSecret = path.empty() ? "/" : trim(path);
            break;
        case "xhttp"_hash:
            node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
            node.Path = path.empty() ? "/" : urlDecode(trim(path));
            break;
        default:
            node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
            node.Path = path.empty() ? "/" : urlDecode(trim(path));
            node.V2rayHttpUpgrade = v2ray_http_upgrade;
            break;
    }
}


void hysteria2Construct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add,
                        const std::string &port, const std::string &password, const std::string &host,
                        const std::string &up, const std::string &down, const std::string &alpn,
                        const std::string &obfsParam, const std::string &obfsPassword, const std::string &sni,
                        const std::string &publicKey, const std::string &ports,
                        tribool udp, tribool tfo,
                        tribool scv, const std::string &underlying_proxy,
                        const std::string &mport, const std::string &fingerprint,
                        const std::string &ca, const std::string &ca_str,
                        uint32_t cwnd, const std::string &hop_interval,
                        uint64_t init_stream_recv_window, uint64_t max_stream_recv_window,
                        uint64_t init_conn_recv_window, uint64_t max_conn_recv_window) {
    commonConstruct(node, ProxyType::Hysteria2, group, remarks, add, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
    node.UpMbps = up;
    node.DownMbps = down;
    node.Up = up;
    node.Down = down;
    // 解析带宽值为整数
    if (!up.empty()) {
        std::string up_val = up;
        if (strFind(up_val, " ")) up_val = up_val.substr(0, up_val.find(" "));
        node.UpSpeed = to_int(up_val);
    }
    if (!down.empty()) {
        std::string down_val = down;
        if (strFind(down_val, " ")) down_val = down_val.substr(0, down_val.find(" "));
        node.DownSpeed = to_int(down_val);
    }
    node.Alpn = alpn;
    node.OBFSParam = obfsParam;
    node.OBFSPassword = obfsPassword;
    node.ServerName = sni;
    node.PublicKey = publicKey;
    node.Ports = ports;
    // 新增 mihomo 参数
    node.Mport = mport;
    node.CertFingerprint = fingerprint;
    node.Ca = ca;
    node.CaStr = ca_str;
    node.CWND = cwnd;
    node.HopInterval = hop_interval;
    node.InitialStreamReceiveWindow = init_stream_recv_window;
    node.MaxStreamReceiveWindow = max_stream_recv_window;
    node.InitialConnectionReceiveWindow = init_conn_recv_window;
    node.MaxConnectionReceiveWindow = max_conn_recv_window;
}

void tuicConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add,
                   const std::string &port, const std::string &password, const std::string &congestion_control,
                   const std::string &alpn,
                   const std::string &sni, const std::string &uuid, const std::string &udpRelayMode,
                   const std::string &token,
                   tribool udp, tribool tfo,
                   tribool scv, tribool reduceRtt, tribool disableSni, uint32_t request_timeout,
                   const std::string &underlying_proxy,
                   uint32_t max_datagram_frame_size, const std::string &heartbeat_interval,
                   uint32_t max_open_streams) {
    commonConstruct(node, ProxyType::TUIC, group, remarks, add, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.Alpn = alpn;
    node.ServerName = sni;
    node.CongestionControl = congestion_control;
    node.ReduceRtt = reduceRtt;
    node.DisableSni = disableSni;
    node.UserId = uuid;
    node.UdpRelayMode = udpRelayMode;
    node.token = token;
    node.RequestTimeout = request_timeout;
    // 新增 mihomo 参数
    node.MaxDatagramFrameSize = max_datagram_frame_size;
    node.HeartbeatInterval = heartbeat_interval;
    node.MaxOpenStreams = max_open_streams;
}


void explodeVmess(std::string vmess, Proxy &node) {
    std::string version, ps, add, port, type, id, aid, net, path, host, tls, sni;
    Document jsondata;
    std::vector<std::string> vArray;

    if (regMatch(vmess, "vmess://([A-Za-z0-9-_]+)\\?(.*)")) //shadowrocket style link
    {
        explodeShadowrocket(vmess, node);
        return;
    } else if (regMatch(vmess, "vmess://(.*?)@(.*)")) {
        explodeStdVMess(vmess, node);
        return;
    } else if (regMatch(vmess, "vmess1://(.*?)\\?(.*)")) //kitsunebi style link
    {
        explodeKitsunebi(vmess, node);
        return;
    }
    vmess = urlSafeBase64Decode(regReplace(vmess, "(vmess|vmess1)://", ""));
    if (regMatch(vmess, "(.*?) = (.*)")) {
        explodeQuan(vmess, node);
        return;
    }
    jsondata.Parse(vmess.data());
    if (jsondata.HasParseError() || !jsondata.IsObject())
        return;

    version = "1"; //link without version will treat as version 1
    GetMember(jsondata, "v", version); //try to get version

    GetMember(jsondata, "ps", ps);
    GetMember(jsondata, "add", add);
    port = GetMember(jsondata, "port");
    if (port == "0")
        return;
    GetMember(jsondata, "type", type);
    GetMember(jsondata, "id", id);
    GetMember(jsondata, "aid", aid);
    GetMember(jsondata, "net", net);
    GetMember(jsondata, "tls", tls);

    GetMember(jsondata, "host", host);
    GetMember(jsondata, "sni", sni);
    switch (to_int(version)) {
        case 1:
            if (!host.empty()) {
                vArray = split(host, ";");
                if (vArray.size() == 2) {
                    host = vArray[0];
                    path = vArray[1];
                }
            }
            break;
        case 2:
            path = GetMember(jsondata, "path");
            break;
    }

    add = trim(add);

    // v2rayN 的 alpn 是逗号分隔字符串，也有面板给数组
    std::vector<std::string> alpnList;
    if (jsondata.HasMember("alpn") && jsondata["alpn"].IsArray()) {
        for (auto &item : jsondata["alpn"].GetArray())
            if (item.IsString() && item.GetStringLength())
                alpnList.emplace_back(item.GetString());
    } else {
        for (const std::string &a : split(GetMember(jsondata, "alpn"), ","))
            if (!trim(a).empty())
                alpnList.emplace_back(trim(a));
    }

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, "auto", path, host, "", tls, sni,
                   alpnList, tribool(), tribool(), tribool(), tribool(), "", GetMember(jsondata, "fp"));
}

void explodeVmessConf(std::string content, std::vector<Proxy> &nodes) {
    Document json;
    rapidjson::Value nodejson;
    std::string group, ps, add, port, type, id, aid, net, path, host, edge, tls, cipher, subid, sni;
    std::string pbk, sid, fp;
    std::string protocol, flow, encryption, xhttp_mode, xhttp_extra, xhttp_download_settings;
    std::vector<std::string> alpnList;
    tribool udp, tfo, scv;
    int configType;
    uint32_t index = nodes.size();
    std::map<std::string, std::string> subdata;
    std::map<std::string, std::string>::iterator iter;
    std::string streamset = "streamSettings", tcpset = "tcpSettings", wsset = "wsSettings", xhttpset = "xhttpSettings";
    regGetMatch(content, "((?i)streamsettings)", 2, 0, &streamset);
    regGetMatch(content, "((?i)tcpsettings)", 2, 0, &tcpset);
    regGetMatch(content, "((?i)wssettings)", 2, 0, &wsset);
    regGetMatch(content, "((?i)xhttpsettings)", 2, 0, &xhttpset);

    json.Parse(content.data());
    if (json.HasParseError() || !json.IsObject())
        return;
    try {
        if (json.HasMember("outbounds")) //single config
        {
            if (json["outbounds"].Size() > 0 && json["outbounds"][0].HasMember("settings") &&
                json["outbounds"][0]["settings"].HasMember("vnext") &&
                json["outbounds"][0]["settings"]["vnext"].Size() > 0) {
                Proxy node;
                nodejson = json["outbounds"][0];
                protocol = GetMember(nodejson, "protocol");
                add = GetMember(nodejson["settings"]["vnext"][0], "address");
                port = GetMember(nodejson["settings"]["vnext"][0], "port");
                if (port == "0")
                    return;
                if (nodejson["settings"]["vnext"][0]["users"].Size()) {
                    id = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "id");
                    aid = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "alterId");
                    cipher = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "security");
                    encryption = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "encryption");
                    flow = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "flow");
                }
                if (nodejson.HasMember(streamset.data())) {
                    const rapidjson::Value &stream = nodejson[streamset.data()];
                    net = GetMember(stream, "network");
                    tls = GetMember(stream, "security");
                    if (tls == "reality" && stream.HasMember("realitySettings") && stream["realitySettings"].IsObject()) {
                        const rapidjson::Value &reality = stream["realitySettings"];
                        pbk = GetMember(reality, "publicKey");
                        sid = GetMember(reality, "shortId");
                        fp = GetMember(reality, "fingerprint");
                        sni = GetMember(reality, "serverName");
                    } else if (stream.HasMember("tlsSettings") && stream["tlsSettings"].IsObject()) {
                        const rapidjson::Value &tlsSettings = stream["tlsSettings"];
                        sni = GetMember(tlsSettings, "serverName");
                        scv = GetMember(tlsSettings, "allowInsecure");
                        if (tlsSettings.HasMember("alpn") && tlsSettings["alpn"].IsArray()) {
                            for (auto &item: tlsSettings["alpn"].GetArray()) {
                                if (item.IsString())
                                    alpnList.emplace_back(item.GetString());
                            }
                        }
                    }
                    if (net == "ws") {
                        const rapidjson::Value *settings = stream.HasMember(wsset.data()) ? &stream[wsset.data()] : nullptr;
                        path = settings ? GetMember(*settings, "path") : "";
                        if (settings && settings->HasMember("headers")) {
                            host = GetMember((*settings)["headers"], "Host");
                            edge = GetMember((*settings)["headers"], "Edge");
                        }
                    }
                    const rapidjson::Value *settings = stream.HasMember(tcpset.data()) ? &stream[tcpset.data()] : nullptr;
                    if (settings && settings->IsObject() && settings->HasMember("header")) {
                        type = GetMember((*settings)["header"], "type");
                        if (type == "http") {
                            if ((*settings)["header"].HasMember("request")) {
                                if ((*settings)["header"]["request"].HasMember("path") &&
                                    (*settings)["header"]["request"]["path"].Size())
                                    (*settings)["header"]["request"]["path"][0] >> path;
                                if ((*settings)["header"]["request"].HasMember("headers")) {
                                    host = GetMember((*settings)["header"]["request"]["headers"], "Host");
                                    edge = GetMember((*settings)["header"]["request"]["headers"], "Edge");
                                }
                            }
                        }
                    } else if (net == "xhttp") {
                        settings = stream.HasMember(xhttpset.data()) ? &stream[xhttpset.data()] : nullptr;
                        host = settings ? GetMember(*settings, "host") : "";
                        path = settings ? GetMember(*settings, "path") : "";
                        xhttp_mode = settings ? GetMember(*settings, "mode") : "";
                        if (settings) {
                            const XhttpEffective eff = resolveXhttpSettings(*settings);
                            if (!eff.valid) {
                                writeLog(0, "Skipping node: invalid xhttpSettings.extra "
                                            "(must be an object or null)", LOG_LEVEL_WARNING);
                                return;
                            }
                            xhttp_extra = eff.extra;
                            xhttp_download_settings = eff.downloadSettings;
                        }
                    }
                }
                if (protocol == "vless") {
                    vlessConstruct(node, XRAY_DEFAULT_GROUP, add + ":" + port, add, port, "", id, aid, net, "auto",
                                   flow, "", path, host, edge, tls, pbk, sid, fp, sni, alpnList, "",
                                   udp, tfo, scv, tribool(), "", tribool(), encryption);
                    if (net == "xhttp" &&
                        !assignXhttpFields(node, xhttp_mode, xhttp_extra, xhttp_download_settings)) {
                        writeLog(0, "Skipping node: invalid downloadSettings", LOG_LEVEL_WARNING);
                        return;
                    }
                } else {
                    vmessConstruct(node, V2RAY_DEFAULT_GROUP, add + ":" + port, add, port, type, id, aid, net, cipher,
                                   path, host, edge, tls, "", std::vector<std::string>{}, udp, tfo, scv);
                }
                nodes.emplace_back(std::move(node));
            }
            return;
        }
    } catch (std::exception &e) {
        //writeLog(0, "VMessConf parser throws an error. Leaving...", LOG_LEVEL_WARNING);
        //return;
        //ignore
        throw;
    }
    //read all subscribe remark as group name
    for (uint32_t i = 0; i < json["subItem"].Size(); i++)
        subdata.insert(std::pair<std::string, std::string>(json["subItem"][i]["id"].GetString(),
                                                           json["subItem"][i]["remarks"].GetString()));

    for (uint32_t i = 0; i < json["vmess"].Size(); i++) {
        Proxy node;
        if (json["vmess"][i]["address"].IsNull() || json["vmess"][i]["port"].IsNull() ||
            json["vmess"][i]["id"].IsNull())
            continue;

        //common info
        json["vmess"][i]["remarks"] >> ps;
        json["vmess"][i]["address"] >> add;
        port = GetMember(json["vmess"][i], "port");
        if (port == "0")
            continue;
        json["vmess"][i]["subid"] >> subid;

        if (!subid.empty()) {
            iter = subdata.find(subid);
            if (iter != subdata.end())
                group = iter->second;
        }
        if (ps.empty())
            ps = add + ":" + port;

        scv = GetMember(json["vmess"][i], "allowInsecure");
        json["vmess"][i]["configType"] >> configType;
        switch (configType) {
            case 1: //vmess config
                json["vmess"][i]["headerType"] >> type;
                json["vmess"][i]["id"] >> id;
                json["vmess"][i]["alterId"] >> aid;
                json["vmess"][i]["network"] >> net;
                json["vmess"][i]["path"] >> path;
                json["vmess"][i]["requestHost"] >> host;
                json["vmess"][i]["streamSecurity"] >> tls;
                json["vmess"][i]["security"] >> cipher;
                json["vmess"][i]["sni"] >> sni;
                vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, cipher, path, host, "",
                               tls, sni, std::vector<std::string>{}, udp, tfo, scv);
                break;
            case 3: //ss config
                json["vmess"][i]["id"] >> id;
                json["vmess"][i]["security"] >> cipher;
                ssConstruct(node, SS_DEFAULT_GROUP, ps, add, port, id, cipher, "", "", udp, tfo, scv);
                break;
            case 4: //socks config
                socksConstruct(node, SOCKS_DEFAULT_GROUP, ps, add, port, "", "", udp, tfo, scv);
                break;
            default:
                continue;
        }
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSS(std::string ss, Proxy &node) {
    std::string ps, password, method, server, port, plugins, plugin, pluginopts, addition, group = SS_DEFAULT_GROUP,
            secret;
    //std::vector<std::string> args, secret;
    ss = replaceAllDistinct(ss.substr(5), "/?", "?");
    if (strFind(ss, "#")) {
        auto sspos = ss.find('#');
        ps = urlDecode(ss.substr(sspos + 1));
        ss.erase(sspos);
    }

    if (strFind(ss, "?")) {
        addition = ss.substr(ss.find('?') + 1);
        plugins = urlDecode(getUrlArg(addition, "plugin"));
        auto pluginpos = plugins.find(';');
        plugin = plugins.substr(0, pluginpos);
        pluginopts = plugins.substr(pluginpos + 1);
        group = getUrlArg(addition, "group");
        if (!group.empty())
            group = urlSafeBase64Decode(group);
        // 3x-ui 等 Xray 面板的 ss 链接用 xray 风格 query(type=ws) 携带传输层，
        // 线上格式与 SIP003 v2ray-plugin(websocket) 等价，映射后 mihomo/sing-box 可用
        if (plugin.empty() && getUrlArg(addition, "type") == "ws") {
            plugin = "v2ray-plugin";
            pluginopts = "mode=websocket";
            if (getUrlArg(addition, "security") == "tls")
                pluginopts += ";tls";
            std::string wshost = urlDecode(getUrlArg(addition, "host"));
            if (wshost.empty())
                wshost = urlDecode(getUrlArg(addition, "sni"));
            std::string wspath = urlDecode(getUrlArg(addition, "path"));
            if (!wshost.empty())
                pluginopts += ";host=" + wshost;
            if (!wspath.empty())
                pluginopts += ";path=" + wspath;
        }
        ss.erase(ss.find('?'));
    }
    if (strFind(ss, "@")) {
        if (regGetMatch(ss, "(\\S+?)@(\\S+):(\\d+)", 4, 0, &secret, &server, &port))
            return;
        // SIP002: AEAD-2022 套件的 userinfo 是百分号编码的明文 "method:password"，不是 base64；
        // 明文解码后必含 ':'，而 base64 字母表不含 ':'，以此区分两种形式
        std::string userinfo = urlDecode(secret);
        if (!strFind(userinfo, ":"))
            userinfo = urlSafeBase64Decode(userinfo);
        if (regGetMatch(userinfo, "(\\S+?):(\\S+)", 3, 0, &method, &password))
            return;
    } else {
        if (regGetMatch(urlSafeBase64Decode(ss), "(\\S+?):(\\S+)@(\\S+):(\\d+)", 5, 0, &method, &password, &server,
                        &port))
            return;
    }
    if (port == "0")
        return;
    if (ps.empty())
        ps = server + ":" + port;

    ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
}

void explodeSSD(std::string link, std::vector<Proxy> &nodes) {
    Document jsondata;
    uint32_t index = nodes.size(), listType = 0, listCount = 0;
    std::string group, port, method, password, server, remarks;
    std::string plugin, pluginopts;
    std::map<uint32_t, std::string> node_map;

    link = urlSafeBase64Decode(link.substr(6));
    jsondata.Parse(link.c_str());
    if (jsondata.HasParseError() || !jsondata.IsObject())
        return;
    if (!jsondata.HasMember("servers"))
        return;
    GetMember(jsondata, "airport", group);

    if (jsondata["servers"].IsArray()) {
        listType = 0;
        listCount = jsondata["servers"].Size();
    } else if (jsondata["servers"].IsObject()) {
        listType = 1;
        listCount = jsondata["servers"].MemberCount();
        uint32_t node_index = 0;
        for (rapidjson::Value::MemberIterator iter = jsondata["servers"].MemberBegin();
             iter != jsondata["servers"].MemberEnd(); iter++) {
            node_map.emplace(node_index, iter->name.GetString());
            node_index++;
        }
    } else
        return;

    rapidjson::Value singlenode;
    for (uint32_t i = 0; i < listCount; i++) {
        //get default info
        port = GetMember(jsondata, "port");
        method = GetMember(jsondata, "encryption");
        password = GetMember(jsondata, "password");
        plugin = GetMember(jsondata, "plugin");
        pluginopts = GetMember(jsondata, "plugin_options");

        //get server-specific info
        switch (listType) {
            case 0:
                singlenode = jsondata["servers"][i];
                break;
            case 1:
                singlenode = jsondata["servers"].FindMember(node_map[i].data())->value;
                break;
            default:
                continue;
        }
        singlenode["server"] >> server;
        GetMember(singlenode, "remarks", remarks);
        GetMember(singlenode, "port", port);
        GetMember(singlenode, "encryption", method);
        GetMember(singlenode, "password", password);
        GetMember(singlenode, "plugin", plugin);
        GetMember(singlenode, "plugin_options", pluginopts);

        if (port == "0")
            continue;

        Proxy node;
        ssConstruct(node, group, remarks, server, port, password, method, plugin, pluginopts);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSAndroid(std::string ss, std::vector<Proxy> &nodes) {
    std::string ps, password, method, server, port, group = SS_DEFAULT_GROUP;
    std::string plugin, pluginopts;

    Document json;
    auto index = nodes.size();
    //first add some extra data before parsing
    ss = "{\"nodes\":" + ss + "}";
    json.Parse(ss.data());
    if (json.HasParseError() || !json.IsObject())
        return;

    for (uint32_t i = 0; i < json["nodes"].Size(); i++) {
        Proxy node;
        server = GetMember(json["nodes"][i], "server");
        if (server.empty())
            continue;
        ps = GetMember(json["nodes"][i], "remarks");
        port = GetMember(json["nodes"][i], "server_port");
        if (port == "0")
            continue;
        if (ps.empty())
            ps = server + ":" + port;
        password = GetMember(json["nodes"][i], "password");
        method = GetMember(json["nodes"][i], "method");
        plugin = GetMember(json["nodes"][i], "plugin");
        pluginopts = GetMember(json["nodes"][i], "plugin_opts");

        ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSConf(std::string content, std::vector<Proxy> &nodes) {
    Document json;
    std::string ps, password, method, server, port, plugin, pluginopts, group = SS_DEFAULT_GROUP;
    auto index = nodes.size();

    json.Parse(content.data());
    if (json.HasParseError() || !json.IsObject())
        return;
    const char *section = json.HasMember("version") && json.HasMember("servers") ? "servers" : "configs";
    if (!json.HasMember(section))
        return;
    GetMember(json, "remarks", group);

    for (uint32_t i = 0; i < json[section].Size(); i++) {
        Proxy node;
        ps = GetMember(json[section][i], "remarks");
        port = GetMember(json[section][i], "server_port");
        if (port == "0")
            continue;
        if (ps.empty())
            ps = server + ":" + port;

        password = GetMember(json[section][i], "password");
        method = GetMember(json[section][i], "method");
        server = GetMember(json[section][i], "server");
        plugin = GetMember(json[section][i], "plugin");
        pluginopts = GetMember(json[section][i], "plugin_opts");

        node.Id = index;
        ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSR(std::string ssr, Proxy &node) {
    std::string strobfs;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam;
    ssr = replaceAllDistinct(ssr.substr(6), "\r", "");
    ssr = urlSafeBase64Decode(ssr);
    if (strFind(ssr, "/?")) {
        strobfs = ssr.substr(ssr.find("/?") + 2);
        ssr = ssr.substr(0, ssr.find("/?"));
        group = urlSafeBase64Decode(getUrlArg(strobfs, "group"));
        remarks = urlSafeBase64Decode(getUrlArg(strobfs, "remarks"));
        obfsparam = regReplace(urlSafeBase64Decode(getUrlArg(strobfs, "obfsparam")), "\\s", "");
        protoparam = regReplace(urlSafeBase64Decode(getUrlArg(strobfs, "protoparam")), "\\s", "");
    }

    if (regGetMatch(ssr, "(\\S+):(\\d+?):(\\S+?):(\\S+?):(\\S+?):(\\S+)", 7, 0, &server, &port, &protocol, &method,
                    &obfs, &password))
        return;
    password = urlSafeBase64Decode(password);
    if (port == "0")
        return;

    if (group.empty())
        group = SSR_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;

    if (find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") &&
        (protocol.empty() || protocol == "origin")) {
        ssConstruct(node, group, remarks, server, port, password, method, "", "");
    } else {
        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
    }
}

void explodeSSRConf(std::string content, std::vector<Proxy> &nodes) {
    Document json;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam, plugin,
            pluginopts;
    auto index = nodes.size();

    json.Parse(content.data());
    if (json.HasParseError() || !json.IsObject())
        return;

    if (json.HasMember("local_port") && json.HasMember("local_address")) //single libev config
    {
        Proxy node;
        server = GetMember(json, "server");
        port = GetMember(json, "server_port");
        remarks = server + ":" + port;
        method = GetMember(json, "method");
        obfs = GetMember(json, "obfs");
        protocol = GetMember(json, "protocol");
        if (find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() &&
            (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin")) {
            plugin = GetMember(json, "plugin");
            pluginopts = GetMember(json, "plugin_opts");
            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts);
        } else {
            protoparam = GetMember(json, "protocol_param");
            obfsparam = GetMember(json, "obfs_param");
            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, obfs, password, obfsparam,
                         protoparam);
        }
        nodes.emplace_back(std::move(node));
        return;
    }

    for (uint32_t i = 0; i < json["configs"].Size(); i++) {
        Proxy node;
        group = GetMember(json["configs"][i], "group");
        if (group.empty())
            group = SSR_DEFAULT_GROUP;
        remarks = GetMember(json["configs"][i], "remarks");
        server = GetMember(json["configs"][i], "server");
        port = GetMember(json["configs"][i], "server_port");
        if (port == "0")
            continue;
        if (remarks.empty())
            remarks = server + ":" + port;

        password = GetMember(json["configs"][i], "password");
        method = GetMember(json["configs"][i], "method");

        protocol = GetMember(json["configs"][i], "protocol");
        protoparam = GetMember(json["configs"][i], "protocolparam");
        obfs = GetMember(json["configs"][i], "obfs");
        obfsparam = GetMember(json["configs"][i], "obfsparam");

        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSocks(std::string link, Proxy &node) {
    std::string group, remarks, server, port, username, password;
    if (strFind(link, "socks://")) //v2rayn socks link
    {
        if (strFind(link, "#")) {
            auto pos = link.find('#');
            remarks = urlDecode(link.substr(pos + 1));
            link.erase(pos);
        }
        link = urlSafeBase64Decode(link.substr(8));
        if (strFind(link, "@")) {
            auto userinfo = split(link, '@');
            if (userinfo.size() < 2)
                return;
            link = userinfo[1];
            userinfo = split(userinfo[0], ':');
            if (userinfo.size() < 2)
                return;
            username = userinfo[0];
            password = userinfo[1];
        }
        auto arguments = split(link, ':');
        if (arguments.size() < 2)
            return;
        server = arguments[0];
        port = arguments[1];
    } else if (strFind(link, "https://t.me/socks") || strFind(link, "tg://socks")) //telegram style socks link
    {
        server = getUrlArg(link, "server");
        port = getUrlArg(link, "port");
        username = urlDecode(getUrlArg(link, "user"));
        password = urlDecode(getUrlArg(link, "pass"));
        remarks = urlDecode(getUrlArg(link, "remarks"));
        group = urlDecode(getUrlArg(link, "group"));
    }
    if (group.empty())
        group = SOCKS_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;
    if (port == "0")
        return;

    socksConstruct(node, group, remarks, server, port, username, password);
}

void explodeHTTP(const std::string &link, Proxy &node) {
    std::string group, remarks, server, port, username, password;
    server = getUrlArg(link, "server");
    port = getUrlArg(link, "port");
    username = urlDecode(getUrlArg(link, "user"));
    password = urlDecode(getUrlArg(link, "pass"));
    remarks = urlDecode(getUrlArg(link, "remarks"));
    group = urlDecode(getUrlArg(link, "group"));

    if (group.empty())
        group = HTTP_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;
    if (port == "0")
        return;

    httpConstruct(node, group, remarks, server, port, username, password, strFind(link, "/https"));
}

void explodeHTTPSub(std::string link, Proxy &node) {
    std::string group, remarks, server, port, username, password;
    std::string addition;
    bool tls = strFind(link, "https://");
    auto pos = link.find('?');
    if (pos != std::string::npos) {
        addition = link.substr(pos + 1);
        link.erase(pos);
        remarks = urlDecode(getUrlArg(addition, "remarks"));
        group = urlDecode(getUrlArg(addition, "group"));
    }
    link.erase(0, link.find("://") + 3);
    link = urlSafeBase64Decode(link);
    if (strFind(link, "@")) {
        if (regGetMatch(link, "(.*?):(.*?)@(.*):(.*)", 5, 0, &username, &password, &server, &port))
            return;
    } else {
        if (regGetMatch(link, "(.*):(.*)", 3, 0, &server, &port))
            return;
    }

    if (group.empty())
        group = HTTP_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;
    if (port == "0")
        return;

    httpConstruct(node, group, remarks, server, port, username, password, tls);
}

void explodeTrojan(std::string trojan, Proxy &node) {
    std::string server, port, psk, addition, group, remark, host, path, network, fp, sni;
    tribool tfo, scv;
    if (startsWith(trojan, "trojan://")) {
        trojan.erase(0, 9);
    }
    if (startsWith(trojan, "trojan-go://")) {
        trojan.erase(0, 12);
    }
    extractRemark(trojan, remark);
    string_size pos;
    pos = trojan.find('?');
    if (pos != std::string::npos) {
        addition = trojan.substr(pos + 1);
        trojan.erase(pos);
    }

    if (regGetMatch(trojan, "(.*?)@(.*):(.*)", 4, 0, &psk, &server, &port))
        return;
    if (port == "0")
        return;
    psk = decodeUserinfo(psk);

    sni = getUrlArg(addition, "sni");
    host = getUrlArg(addition, "host");
    if (host.empty())
        host = sni;
    if (host.empty())
        host = getUrlArg(addition, "peer");
    tfo = getUrlArg(addition, "tfo");
    fp = getUrlArg(addition, "fp");
    scv = getUrlArg(addition, "allowInsecure");
    group = urlDecode(getUrlArg(addition, "group"));

    if (getUrlArg(addition, "ws") == "1") {
        path = getUrlArg(addition, "wspath");
        network = "ws";
    }
    // support the trojan link format used by v2ryaN and X-ui.
    // format: trojan://{password}@{server}:{port}?type=ws&security=tls&path={path (urlencoded)}&sni={host}#{name}
    else if (getUrlArg(addition, "type") == "ws") {
        path = getUrlArg(addition, "path");
        if (path.substr(0, 3) == "%2F")
            path = urlDecode(path);
        network = "ws";
    }

    else if (getUrlArg(addition, "type") == "grpc") {  
        path = getUrlArg(addition, "serviceName");  
        network = "grpc";  
    }
    
    if (remark.empty())
        remark = server + ":" + port;
    if (group.empty())
        group = TROJAN_DEFAULT_GROUP;
    std::vector<std::string> alpnList = getUrlAlpnList(addition);
    // xray 允许 trojan 走明文传输(security=none)；参数缺省时按惯例视为 TLS
    std::string security = getUrlArg(addition, "security");
    trojanConstruct(node, group, remark, server, port, psk, network, host, path, fp, sni, alpnList,
                    security != "none", tribool(), tfo, scv);
    // v2rayN/3x-ui 风格 Reality: security=reality&pbk=&sid=（复用 VLESS 同名承载字段）
    if (security == "reality") {
        node.PublicKey = urlDecode(getUrlArg(addition, "pbk"));
        node.ShortId = getUrlArg(addition, "sid");
    }
}

void explodeVless(std::string vless, Proxy &node) {
    if (regMatch(vless, "vless://(.*?)@(.*)")) {
        explodeStdVless(vless, node);
        return;
    }
}

void explodeMierus(std::string mierus, Proxy &node) {
    if (strFind(mierus, "mierus://")) {
        if (regMatch(mierus, "mierus://(.*?)@(.*)")) {
            explodeStdMieru(mierus.substr(9), node);
        } else {
            mierus = urlSafeBase64Decode(mierus.substr(9));
            explodeStdMieru(mierus, node);
        }
    } else if (strFind(mierus, "mieru://")) {
        if (regMatch(mierus, "mieru://(.*?)@(.*)")) {
            explodeStdMieru(mierus.substr(8), node);
        } else {
            mierus = urlSafeBase64Decode(mierus.substr(8));
            explodeStdMieru(mierus, node);
        }
    }
}

void explodeHysteria(std::string hysteria, Proxy &node) {
    hysteria = regReplace(hysteria, "(hysteria|hy)://", "hysteria://");
    if (regMatch(hysteria, "hysteria://(.*?)[:](.*)")) {
        explodeStdHysteria(hysteria, node);
        return;
    }
}

void explodeHysteria2(std::string hysteria2, Proxy &node) {
    hysteria2 = regReplace(hysteria2, "(hysteria2|hy2)://", "hysteria2://");

    // replace /? with ?
    hysteria2 = regReplace(hysteria2, "/\\?", "?", true, false);
    if (regMatch(hysteria2, "hysteria2://(.*?)[:](.*)")) {
        explodeStdHysteria2(hysteria2, node);
        return;
    }
}

void explodeQuan(const std::string &quan, Proxy &node) {
    std::string strTemp, itemName, itemVal;
    std::string group = V2RAY_DEFAULT_GROUP, ps, add, port, cipher, type = "none", id, aid = "0", net = "tcp", path,
            host, edge, tls;
    string_array configs, vArray, headers;
    strTemp = regReplace(quan, "(.*?) = (.*)", "$1,$2");
    configs = split(strTemp, ",");

    if (configs[1] == "vmess") {
        if (configs.size() < 6)
            return;
        ps = trim(configs[0]);
        add = trim(configs[2]);
        port = trim(configs[3]);
        if (port == "0")
            return;
        cipher = trim(configs[4]);
        id = trim(replaceAllDistinct(configs[5], "\"", ""));

        //read link
        for (uint32_t i = 6; i < configs.size(); i++) {
            vArray = split_first(configs[i], "=");
            if (vArray.size() < 2)
                continue;
            itemName = trim(vArray[0]);
            itemVal = trim(vArray[1]);
            switch (hash_(itemName)) {
                case "group"_hash:
                    group = itemVal;
                    break;
                case "over-tls"_hash:
                    tls = itemVal == "true" ? "tls" : "";
                    break;
                case "tls-host"_hash:
                    host = itemVal;
                    break;
                case "obfs-path"_hash:
                    path = replaceAllDistinct(itemVal, "\"", "");
                    break;
                case "obfs-header"_hash:
                    headers = split(replaceAllDistinct(replaceAllDistinct(itemVal, "\"", ""), "[Rr][Nn]", "|"), "|");
                    for (std::string &x: headers) {
                        if (regFind(x, "(?i)Host: "))
                            host = x.substr(6);
                        else if (regFind(x, "(?i)Edge: "))
                            edge = x.substr(6);
                    }
                    break;
                case "obfs"_hash:
                    if (itemVal == "ws")
                        net = "ws";
                    break;
                default:
                    continue;
            }
        }
        if (path.empty())
            path = "/";

        vmessConstruct(node, group, ps, add, port, type, id, aid, net, cipher, path, host, edge, tls, "",
                       std::vector<std::string>{});
    }
}

void explodeNetch(std::string netch, Proxy &node) {
    Document json;
    std::string type, group, remark, address, port, username, password, method, plugin, pluginopts;
    std::string protocol, protoparam, obfs, obfsparam, id, aid, transprot, faketype, host, edge, path, tls, sni, fp;
    tribool udp, tfo, scv;
    netch = urlSafeBase64Decode(netch.substr(8));

    json.Parse(netch.data());
    if (json.HasParseError() || !json.IsObject())
        return;
    type = GetMember(json, "Type");
    group = GetMember(json, "Group");
    remark = GetMember(json, "Remark");
    address = GetMember(json, "Hostname");
    udp = GetMember(json, "EnableUDP");
    tfo = GetMember(json, "EnableTFO");
    scv = GetMember(json, "AllowInsecure");
    port = GetMember(json, "Port");
    fp = GetMember(json, "FingerPrint");
    if (port == "0")
        return;
    method = GetMember(json, "EncryptMethod");
    password = GetMember(json, "Password");
    if (remark.empty())
        remark = address + ":" + port;
    switch (hash_(type)) {
        case "SS"_hash:
            plugin = GetMember(json, "Plugin");
            pluginopts = GetMember(json, "PluginOption");
            if (group.empty())
                group = SS_DEFAULT_GROUP;
            ssConstruct(node, group, remark, address, port, password, method, plugin, pluginopts, udp, tfo, scv);
            break;
        case "SSR"_hash:
            protocol = GetMember(json, "Protocol");
            obfs = GetMember(json, "OBFS");
            if (find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() &&
                (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin")) {
                plugin = GetMember(json, "Plugin");
                pluginopts = GetMember(json, "PluginOption");
                if (group.empty())
                    group = SS_DEFAULT_GROUP;
                ssConstruct(node, group, remark, address, port, password, method, plugin, pluginopts, udp, tfo, scv);
            } else {
                protoparam = GetMember(json, "ProtocolParam");
                obfsparam = GetMember(json, "OBFSParam");
                if (group.empty())
                    group = SSR_DEFAULT_GROUP;
                ssrConstruct(node, group, remark, address, port, protocol, method, obfs, password, obfsparam,
                             protoparam, udp, tfo, scv);
            }
            break;
        case "VMess"_hash:
            id = GetMember(json, "UserID");
            aid = GetMember(json, "AlterID");
            transprot = GetMember(json, "TransferProtocol");
            faketype = GetMember(json, "FakeType");
            host = GetMember(json, "Host");
            path = GetMember(json, "Path");
            edge = GetMember(json, "Edge");
            tls = GetMember(json, "TLSSecure");
            sni = GetMember(json, "ServerName");

            if (group.empty())
                group = V2RAY_DEFAULT_GROUP;
            vmessConstruct(node, group, remark, address, port, faketype, id, aid, transprot, method, path, host, edge,
                           tls, sni, std::vector<std::string>{}, udp, tfo, scv);
            break;
        case "Socks5"_hash:
            username = GetMember(json, "Username");
            if (group.empty())
                group = SOCKS_DEFAULT_GROUP;
            socksConstruct(node, group, remark, address, port, username, password, udp, tfo, scv);
            break;
        case "HTTP"_hash:
        case "HTTPS"_hash:
            if (group.empty())
                group = HTTP_DEFAULT_GROUP;
            httpConstruct(node, group, remark, address, port, username, password, type == "HTTPS", tfo, scv);
            break;
        case "Trojan"_hash:
            host = GetMember(json, "Host");
            path = GetMember(json, "Path");
            transprot = GetMember(json, "TransferProtocol");
            tls = GetMember(json, "TLSSecure");
            sni = host;
            if (group.empty())
                group = TROJAN_DEFAULT_GROUP;
            trojanConstruct(node, group, remark, address, port, password, transprot, host, path, fp, sni,
                            std::vector<std::string>{}, tls == "true",
                            udp,
                            tfo, scv);
            break;
        case "Snell"_hash:
            obfs = GetMember(json, "OBFS");
            host = GetMember(json, "Host");
            aid = GetMember(json, "SnellVersion");
            if (group.empty())
                group = SNELL_DEFAULT_GROUP;
            snellConstruct(node, group, remark, address, port, password, obfs, host, to_int(aid, 0), udp, tfo, scv);
            break;
    }
}

void explodeClash(Node yamlnode, std::vector<Proxy> &nodes) {
    Node singleproxy;
    uint32_t index = nodes.size();
    const std::string section = yamlnode["proxies"].IsDefined() ? "proxies" : "Proxy";
    for (uint32_t i = 0; i < yamlnode[section].size(); i++) {
        // 单个节点的字段异常（如整数字段写了范围或非数字）只跳过该节点，不让整份订阅失败
        try {
            std::string proxytype, ps, server, port, cipher, group, password = "", ports, tempPassword; //common
            std::string type = "none", id, aid = "0", net = "tcp", path, host, edge, tls, sni; //vmess
            std::string fp = "chrome", pbk, sid, packet_encoding, encryption; //vless
            std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, pluginopts_mux; //ss
            std::string protocol, protoparam, obfs, obfsparam; //ssr
            std::string flow, mode, xhttp_mode, xhttp_headers_json, xhttp_padding_bytes, xhttp_clash_download, xhttp_sc_max_post, xhttp_reuse_json, xhttp_clash_opts; //trojan/xhttp
            uint32_t grpc_max_connections = 0, grpc_min_streams = 0, grpc_max_streams = 0;
            tribool xhttp_no_grpc_header;
            std::string user; //socks
            std::string ip, ipv6, private_key, public_key, mtu; //wireguard
            std::string auth, up, down, obfsParam, insecure, alpn; //hysteria
            std::string obfsPassword; //hysteria2
            std::string congestion_control, udp_relay_mode, token; // tuic
            std::string underlying_proxy;
            string_array dns_server;
            std::vector<String> alpns;
            String alpn2;
            std::string fingerprint, multiplexing, transfer_protocol, v2ray_http_upgrade;
            tribool udp, tfo, scv;
            bool reduceRtt, disableSni; //tuic
            std::vector<std::string> alpnList;
            Proxy node;
            singleproxy = yamlnode[section][i];
            singleproxy["type"] >>= proxytype;
            proxytype = toLower(proxytype);
            singleproxy["name"] >>= ps;
            singleproxy["server"] >>= server;
            singleproxy["port"] >>= port;
            singleproxy["port-range"] >>= ports;

            // tailscale 经 tsnet 登录控制面，本就没有 server/port
            if ((port.empty() || port == "0") && ports.empty() && proxytype != "tailscale")
                continue;
            udp = safe_as<std::string>(singleproxy["udp"]);
            scv = safe_as<std::string>(singleproxy["skip-cert-verify"]);
            singleproxy["dialer-proxy"] >>= underlying_proxy;
            // BasicOption 拨号选项：mihomo 所有出站协议共有，故在此统一读取，
            // 不经各协议的 construct 形参传递（那条路要给十余个协议改签名）。
            if (singleproxy["mptcp"].IsDefined())
                node.MPTCP = safe_as<std::string>(singleproxy["mptcp"]) == "true";
            singleproxy["interface-name"] >>= node.InterfaceName;
            if (singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            switch (hash_(proxytype)) {
                case "vmess"_hash:
                    singleproxy["uuid"] >>= id;
                    if (id.length() < 36) {
                        break;
                    }
                    group = V2RAY_DEFAULT_GROUP;
                    singleproxy["alterId"] >>= aid;
                    singleproxy["cipher"] >>= cipher;
                    net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
                    singleproxy["servername"] >>= sni;
                    switch (hash_(net)) {
                        case "http"_hash:
                            singleproxy["http-opts"]["path"][0] >>= path;
                            singleproxy["http-opts"]["headers"]["Host"][0] >>= host;
                            edge.clear();
                            break;
                        case "ws"_hash:
                            if (singleproxy["ws-opts"].IsDefined()) {
                                path = singleproxy["ws-opts"]["path"].IsDefined()
                                           ? safe_as<std::string>(
                                               singleproxy["ws-opts"]["path"])
                                           : "/";
                                singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                                if (host.empty()) {
                                    singleproxy["ws-opts"]["headers"]["host"] >>= host;
                                }
                                singleproxy["ws-opts"]["headers"]["Edge"] >>= edge;
                            } else {
                                path = singleproxy["ws-path"].IsDefined()
                                           ? safe_as<std::string>(singleproxy["ws-path"])
                                           : "/";
                                singleproxy["ws-headers"]["Host"] >>= host;
                                singleproxy["ws-headers"]["Edge"] >>= edge;
                            }
                            break;
                        case "h2"_hash:
                            singleproxy["h2-opts"]["path"] >>= path;
                            singleproxy["h2-opts"]["host"][0] >>= host;
                            edge.clear();
                            break;
                        case "grpc"_hash:
                            singleproxy["servername"] >>= host;
                            singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                            edge.clear();
                            break;
                    }
                    tls = safe_as<std::string>(singleproxy["tls"]) == "true" ? "tls" : "";
                    singleproxy["alpn"] >>= alpnList;
                    vmessConstruct(node, group, ps, server, port, "", id, aid, net, cipher, path, host, edge, tls, sni,
                                   alpnList, udp,
                                   tfo, scv, tribool(), underlying_proxy);
                    // VMess AEAD 专有能力，VLESS 无此概念（mihomo VmessOption / sing-box
                    // VMessOutboundOptions 才有）。在 construct 之后赋值，不焊进函数签名。
                    if (singleproxy["global-padding"].IsDefined())
                        node.GlobalPadding = safe_as<std::string>(singleproxy["global-padding"]) == "true";
                    if (singleproxy["authenticated-length"].IsDefined())
                        node.AuthenticatedLength =
                            safe_as<std::string>(singleproxy["authenticated-length"]) == "true";
                    break;
                case "ss"_hash:
                    group = SS_DEFAULT_GROUP;

                    singleproxy["cipher"] >>= cipher;
                    singleproxy["password"] >>= password;
                    if (singleproxy["plugin"].IsDefined()) {
                        switch (hash_(safe_as<std::string>(singleproxy["plugin"]))) {
                            case "obfs"_hash:
                                plugin = "obfs-local";
                                if (singleproxy["plugin-opts"].IsDefined()) {
                                    singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                                    singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                                }
                                break;
                            case "v2ray-plugin"_hash:
                                plugin = "v2ray-plugin";
                                if (singleproxy["plugin-opts"].IsDefined()) {
                                    singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                                    singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                                    tls = safe_as<bool>(singleproxy["plugin-opts"]["tls"]) ? "tls;" : "";
                                    singleproxy["plugin-opts"]["path"] >>= path;
                                    pluginopts_mux = safe_as<bool>(singleproxy["plugin-opts"]["mux"]) ? "4" : "";
                                }
                                break;
                            case "shadow-tls"_hash:
                            case "restls"_hash:
                            case "kcptun"_hash:
                                // 丢掉插件会退化成连不上的裸 SS。plugin-opts 按 SIP003 "k=v;k=v" 存，
                                // 与 ss 链接的 plugin 参数同一表示，导出 Clash 时再拆回
                                // ponytail: 只取标量；值含 ';' 或数组（shadow-tls 的 alpn）会丢，mihomo 有默认值
                                plugin = safe_as<std::string>(singleproxy["plugin"]);
                                if (singleproxy["plugin-opts"].IsMap()) {
                                    for (const auto &kv : singleproxy["plugin-opts"]) {
                                        if (!kv.second.IsScalar())
                                            continue;
                                        if (!pluginopts.empty())
                                            pluginopts += ";";
                                        pluginopts += kv.first.as<std::string>() + "=" + kv.second.as<std::string>();
                                    }
                                }
                                break;
                            default:
                                break;
                        }
                    } else if (singleproxy["obfs"].IsDefined()) {
                        plugin = "obfs-local";
                        singleproxy["obfs"] >>= pluginopts_mode;
                        singleproxy["obfs-host"] >>= pluginopts_host;
                    } else if (safe_as<std::string>(singleproxy["network"]) == "ws") {
                        // Sub-Store 等会给 ss 透传 xray 风格的 network/ws-opts（mihomo 无此字段），
                        // 线上格式与 SIP003 v2ray-plugin(websocket) 等价，按插件映射
                        plugin = "v2ray-plugin";
                        pluginopts_mode = "websocket";
                        tls = safe_as<bool>(singleproxy["tls"]) ? "tls;" : "";
                        path.clear();
                        pluginopts_host.clear();
                        pluginopts_mux.clear();
                        singleproxy["ws-opts"]["path"] >>= path;
                        singleproxy["ws-opts"]["headers"]["Host"] >>= pluginopts_host;
                        if (pluginopts_host.empty())
                            singleproxy["ws-opts"]["headers"]["host"] >>= pluginopts_host;
                    } else {
                        // xhttp/grpc 等 xray 传输在目标内核的 ss 上无法表达，
                        // 静默输出裸 TCP 节点必然连不上，跳过并留日志
                        std::string ssnet = safe_as<std::string>(singleproxy["network"]);
                        if (!ssnet.empty() && ssnet != "tcp") {
                            writeLog(0, "Skipping SS node '" + ps + "': unsupported network '" + ssnet + "'",
                                     LOG_LEVEL_WARNING);
                            continue;
                        }
                        plugin.clear();
                    }

                    switch (hash_(plugin)) {
                        case "simple-obfs"_hash:
                        case "obfs-local"_hash:
                            pluginopts = "obfs=" + pluginopts_mode;
                            pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
                            break;
                        case "v2ray-plugin"_hash:
                            pluginopts = "mode=" + pluginopts_mode + ";" + tls;
                            if (!pluginopts_host.empty())
                                pluginopts += "host=" + pluginopts_host + ";";
                            if (!path.empty())
                                pluginopts += "path=" + path + ";";
                            if (!pluginopts_mux.empty())
                                pluginopts += "mux=" + pluginopts_mux + ";";
                            break;
                    }

                //support for go-shadowsocks2
                    if (cipher == "AEAD_CHACHA20_POLY1305")
                        cipher = "chacha20-ietf-poly1305";
                    else if (strFind(cipher, "AEAD")) {
                        cipher = replaceAllDistinct(replaceAllDistinct(cipher, "AEAD_", ""), "_", "-");
                        std::transform(cipher.begin(), cipher.end(), cipher.begin(), ::tolower);
                    }

                    {
                        // mihomo: udp-over-tcp(-version) 透传（Sub-Store 等会携带）
                        tribool udp_over_tcp = safe_as<std::string>(singleproxy["udp-over-tcp"]);
                        uint32_t uot_version = 0;
                        if (singleproxy["udp-over-tcp-version"].IsDefined())
                            uot_version = safe_as<uint32_t>(singleproxy["udp-over-tcp-version"]);
                        ssConstruct(node, group, ps, server, port, password, cipher, plugin, pluginopts, udp, tfo, scv,
                                    tribool(), underlying_proxy, udp_over_tcp, uot_version);
                    }
                    break;
                case "socks5"_hash:
                    group = SOCKS_DEFAULT_GROUP;

                    singleproxy["username"] >>= user;
                    singleproxy["password"] >>= password;

                    socksConstruct(node, group, ps, server, port, user, password, udp, tfo, scv,
                                   underlying_proxy);
                    // 丢掉 tls 会让账号密码改走明文
                    node.TLSSecure = safe_as<std::string>(singleproxy["tls"]) == "true";
                    break;
                case "ssr"_hash:
                    group = SSR_DEFAULT_GROUP;

                    singleproxy["cipher"] >>= cipher;
                    if (cipher == "dummy") cipher = "none";
                    singleproxy["password"] >>= password;
                    singleproxy["protocol"] >>= protocol;
                    singleproxy["obfs"] >>= obfs;
                    if (singleproxy["protocol-param"].IsDefined())
                        singleproxy["protocol-param"] >>= protoparam;
                    else
                        singleproxy["protocolparam"] >>= protoparam;
                    if (singleproxy["obfs-param"].IsDefined())
                        singleproxy["obfs-param"] >>= obfsparam;
                    else
                        singleproxy["obfsparam"] >>= obfsparam;

                    ssrConstruct(node, group, ps, server, port, protocol, cipher, obfs, password, obfsparam, protoparam,
                                 udp, tfo, scv, underlying_proxy);
                    break;
                case "http"_hash:
                    group = HTTP_DEFAULT_GROUP;

                    singleproxy["username"] >>= user;
                    singleproxy["password"] >>= password;
                    singleproxy["tls"] >>= tls;

                    httpConstruct(node, group, ps, server, port, user, password, tls == "true", tfo, scv, tribool(),
                                  underlying_proxy);
                    break;
                case "trojan"_hash:
                    group = TROJAN_DEFAULT_GROUP;
                    singleproxy["password"] >>= password;
                    singleproxy["sni"] >>= host;
                    singleproxy["sni"] >>= sni;
                    // client-fingerprint 以配置为准，缺省留空（fp 变量默认值 chrome 仅用于 vless）
                    fp.clear();
                    singleproxy["client-fingerprint"] >>= fp;
                    singleproxy["network"] >>= net;
                    switch (hash_(net)) {
                        case "grpc"_hash:
                            singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                            break;
                        case "ws"_hash:
                            singleproxy["ws-opts"]["path"] >>= path;
                            // CDN 场景 ws Host 头可能与 SNI 不同；未定义时保留 sni 回退值
                            if (singleproxy["ws-opts"]["headers"]["Host"].IsDefined())
                                singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                            else if (singleproxy["ws-opts"]["headers"]["host"].IsDefined())
                                singleproxy["ws-opts"]["headers"]["host"] >>= host;
                            break;
                        default:
                            net = "tcp";
                            path.clear();
                            break;
                    }
                    singleproxy["alpn"] >>= alpnList;

                    trojanConstruct(node, group, ps, server, port, password, net, host, path, fp, sni, alpnList, true, udp,
                                    tfo, scv, tribool(), underlying_proxy);
                    if (singleproxy["reality-opts"].IsDefined()) {
                        singleproxy["reality-opts"]["public-key"] >>= pbk;
                        singleproxy["reality-opts"]["short-id"] >>= sid;
                        if (singleproxy["reality-opts"]["support-x25519mlkem768"].IsDefined())
                            node.SupportX25519MLKEM768 =
                                safe_as<std::string>(
                                    singleproxy["reality-opts"]["support-x25519mlkem768"]) == "true";
                        node.PublicKey = pbk;
                        node.ShortId = sid;
                    }
                    break;
                case "snell"_hash:
                    group = SNELL_DEFAULT_GROUP;
                    singleproxy["psk"] >> password;
                    singleproxy["obfs-opts"]["mode"] >>= obfs;
                    singleproxy["obfs-opts"]["host"] >>= host;
                    singleproxy["version"] >>= aid;

                    snellConstruct(node, group, ps, server, port, password, obfs, host, to_int(aid, 0), udp, tfo, scv,
                                   underlying_proxy);
                    break;
                case "wireguard"_hash:
                    group = WG_DEFAULT_GROUP;
                    singleproxy["public-key"] >>= public_key;
                    singleproxy["private-key"] >>= private_key;
                    singleproxy["dns"] >>= dns_server;
                    singleproxy["mtu"] >>= mtu;
                    singleproxy["preshared-key"] >>= password;
                    singleproxy["ip"] >>= ip;
                    singleproxy["ipv6"] >>= ipv6;

                    wireguardConstruct(node, group, ps, server, port, ip, ipv6, private_key, public_key, password,
                                       dns_server, mtu, "0", "", "", udp, underlying_proxy);
                    break;
                case "vless"_hash:
                    group = XRAY_DEFAULT_GROUP;
                    singleproxy["uuid"] >>= id;
                    singleproxy["alterId"] >>= aid;
                    net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
                    sni = singleproxy["sni"].IsDefined()
                              ? safe_as<std::string>(singleproxy["sni"])
                              : safe_as<std::string>(
                                  singleproxy["servername"]);
                    switch (hash_(net)) {
                        case "tcp"_hash:
                        case "http"_hash:
                            singleproxy["http-opts"]["path"][0] >>= path;
                            singleproxy["http-opts"]["headers"]["Host"][0] >>= host;
                            edge.clear();
                            break;
                        case "ws"_hash:
                            if (singleproxy["ws-opts"].IsDefined()) {
                                path = singleproxy["ws-opts"]["path"].IsDefined()
                                           ? safe_as<std::string>(
                                               singleproxy["ws-opts"]["path"])
                                           : "/";
                                singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                                if (host.empty()) {
                                    singleproxy["ws-opts"]["headers"]["host"] >>= host;
                                }
                                singleproxy["ws-opts"]["headers"]["Edge"] >>= edge;
                                if (singleproxy["ws-opts"]["v2ray-http-upgrade"].IsDefined()) {
                                    v2ray_http_upgrade = safe_as<std::string>(singleproxy["ws-opts"]["v2ray-http-upgrade"]);
                                }
                            } else {
                                path = singleproxy["ws-path"].IsDefined()
                                           ? safe_as<std::string>(singleproxy["ws-path"])
                                           : "/";
                                singleproxy["ws-headers"]["Host"] >>= host;
                                singleproxy["ws-headers"]["Edge"] >>= edge;
                            }

                            break;
                        case "h2"_hash:
                            singleproxy["h2-opts"]["path"] >>= path;
                            singleproxy["h2-opts"]["host"][0] >>= host;
                            edge.clear();
                            break;
                        case "grpc"_hash:
                            singleproxy["servername"] >>= host;
                            singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                            singleproxy["grpc-opts"]["grpc-mode"] >>= mode;
                            if (singleproxy["grpc-opts"]["max-connections"].IsDefined())
                                grpc_max_connections = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-connections"]);
                            if (singleproxy["grpc-opts"]["min-streams"].IsDefined())
                                grpc_min_streams = safe_as<uint32_t>(singleproxy["grpc-opts"]["min-streams"]);
                            if (singleproxy["grpc-opts"]["max-streams"].IsDefined())
                                grpc_max_streams = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-streams"]);
                            edge.clear();
                            break;
                        case "xhttp"_hash:
                            singleproxy["xhttp-opts"]["host"] >>= host;
                            singleproxy["xhttp-opts"]["path"] >>= path;
                            singleproxy["xhttp-opts"]["mode"] >>= xhttp_mode;
                            if (singleproxy["xhttp-opts"]["headers"].IsDefined() &&
                                singleproxy["xhttp-opts"]["headers"].IsMap()) {
                                rapidjson::Document hdrsDoc;
                                hdrsDoc.SetObject();
                                auto &ha = hdrsDoc.GetAllocator();
                                for (const auto &kv : singleproxy["xhttp-opts"]["headers"]) {
                                    std::string k = kv.first.as<std::string>();
                                    std::string v = kv.second.as<std::string>();
                                    hdrsDoc.AddMember(rapidjson::Value(k.c_str(), ha),
                                                      rapidjson::Value(v.c_str(), ha), ha);
                                }
                                rapidjson::StringBuffer hbuf;
                                rapidjson::Writer<rapidjson::StringBuffer> hw(hbuf);
                                hdrsDoc.Accept(hw);
                                xhttp_headers_json = hbuf.GetString();
                            }
                            if (singleproxy["xhttp-opts"]["no-grpc-header"].IsDefined())
                                xhttp_no_grpc_header = safe_as<std::string>(
                                    singleproxy["xhttp-opts"]["no-grpc-header"]) == "true";
                            singleproxy["xhttp-opts"]["x-padding-bytes"] >>= xhttp_padding_bytes;
                            if (singleproxy["xhttp-opts"]["sc-max-each-post-bytes"].IsDefined())
                                xhttp_sc_max_post = safe_as<std::string>(
                                    singleproxy["xhttp-opts"]["sc-max-each-post-bytes"]);
                            if (singleproxy["xhttp-opts"]["reuse-settings"].IsDefined() &&
                                singleproxy["xhttp-opts"]["reuse-settings"].IsMap()) {
                                rapidjson::Document rsDoc;
                                rsDoc.SetObject();
                                auto &ra = rsDoc.GetAllocator();
                                const auto &rs = singleproxy["xhttp-opts"]["reuse-settings"];
                                const char *reuseKeys[] = {"max-connections", "max-concurrency",
                                                           "c-max-reuse-times", "h-max-request-times",
                                                           "h-max-reusable-secs", "h-keep-alive-period"};
                                for (const char *k : reuseKeys) {
                                    std::string val;
                                    rs[k] >>= val;
                                    if (!val.empty())
                                        rsDoc.AddMember(rapidjson::Value(k, ra),
                                                        rapidjson::Value(val.c_str(), ra), ra);
                                }
                                if (!rsDoc.ObjectEmpty()) {
                                    rapidjson::StringBuffer rbuf;
                                    rapidjson::Writer<rapidjson::StringBuffer> rw(rbuf);
                                    rsDoc.Accept(rw);
                                    xhttp_reuse_json = rbuf.GetString();
                                }
                            }
                            if (singleproxy["xhttp-opts"]["download-settings"].IsDefined())
                                xhttp_clash_download = clashDownloadToMihomoJson(
                                    singleproxy["xhttp-opts"]["download-settings"]);
                            {
                                // 文档其余标量字段原样透传，键名与 mihomo 文档逐一对应
                                rapidjson::Document xoDoc;
                                xoDoc.SetObject();
                                auto &xa = xoDoc.GetAllocator();
                                if (singleproxy["xhttp-opts"]["x-padding-obfs-mode"].IsDefined())
                                    xoDoc.AddMember("x-padding-obfs-mode",
                                                    safe_as<std::string>(
                                                        singleproxy["xhttp-opts"]["x-padding-obfs-mode"]) == "true",
                                                    xa);
                                static const char *docScalarKeys[] = {
                                    "x-padding-key", "x-padding-header", "x-padding-placement",
                                    "x-padding-method", "uplink-http-method", "session-placement",
                                    "session-key", "session-table", "session-length",
                                    "seq-placement", "seq-key", "uplink-data-placement",
                                    "uplink-data-key", "uplink-chunk-size", "sc-min-posts-interval-ms"};
                                for (const char *k : docScalarKeys) {
                                    std::string val;
                                    singleproxy["xhttp-opts"][k] >>= val;
                                    if (!val.empty())
                                        xoDoc.AddMember(rapidjson::Value(k, xa),
                                                        rapidjson::Value(val.c_str(), xa), xa);
                                }
                                if (!xoDoc.ObjectEmpty()) {
                                    rapidjson::StringBuffer xbuf;
                                    rapidjson::Writer<rapidjson::StringBuffer> xw(xbuf);
                                    xoDoc.Accept(xw);
                                    xhttp_clash_opts = xbuf.GetString();
                                }
                            }
                            edge.clear();
                            break;
                        default:
                            // 未知 network 回退 tcp，不丢节点（理由同链接解析）
                            net = "tcp";
                            break;
                    }

                    tls = safe_as<std::string>(singleproxy["tls"]) == "true" ? "tls" : "";
                    if (singleproxy["reality-opts"].IsDefined()) {
                        singleproxy["reality-opts"]["public-key"] >>= pbk;
                        singleproxy["reality-opts"]["short-id"] >>= sid;
                        if (singleproxy["reality-opts"]["support-x25519mlkem768"].IsDefined())
                            node.SupportX25519MLKEM768 =
                                safe_as<std::string>(
                                    singleproxy["reality-opts"]["support-x25519mlkem768"]) == "true";
                        tls = "reality";
                    }
                    singleproxy["flow"] >>= flow;
                    singleproxy["client-fingerprint"] >>= fp;
                    singleproxy["alpn"] >>= alpnList;
                    singleproxy["packet-encoding"] >>= packet_encoding;
                    singleproxy["encryption"] >>= encryption;
                    {
                        // 新增 mihomo 参数读取
                        std::string ip_version;
                        tribool xudp_flag, packet_addr_flag;
                        tribool ech_enable_flag, v2ray_http_upgrade_fast_open_flag;
                        std::string ech_config, ws_early_data_header_name;
                        uint32_t ws_max_early_data = 0;

                        singleproxy["ip-version"] >>= ip_version;
                        if (singleproxy["xudp"].IsDefined()) {
                            xudp_flag = safe_as<std::string>(singleproxy["xudp"]) == "true";
                        }
                        if (singleproxy["packet-addr"].IsDefined()) {
                            packet_addr_flag = safe_as<std::string>(singleproxy["packet-addr"]) == "true";
                        }
                        // 顶层 ech/ech-config 是早期误写的键，保留读取以兼容旧输出
                        if (singleproxy["ech"].IsDefined()) {
                            ech_enable_flag = safe_as<std::string>(singleproxy["ech"]) == "true";
                        }
                        singleproxy["ech-config"] >>= ech_config;
                        // mihomo 正式键：ech-opts{enable,config}，优先于旧键
                        if (singleproxy["ech-opts"].IsDefined() && singleproxy["ech-opts"].IsMap()) {
                            if (singleproxy["ech-opts"]["enable"].IsDefined())
                                ech_enable_flag = safe_as<std::string>(singleproxy["ech-opts"]["enable"]) == "true";
                            singleproxy["ech-opts"]["config"] >>= ech_config;
                        }
                        if (singleproxy["ws-opts"].IsDefined()) {
                            if (singleproxy["ws-opts"]["max-early-data"].IsDefined()) {
                                ws_max_early_data = safe_as<uint32_t>(singleproxy["ws-opts"]["max-early-data"]);
                            }
                            singleproxy["ws-opts"]["early-data-header-name"] >>= ws_early_data_header_name;
                            if (singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"].IsDefined()) {
                                v2ray_http_upgrade_fast_open_flag = safe_as<std::string>(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"]) == "true";
                            }
                        }

                        bool vless_udp;
                        singleproxy["udp"] >> vless_udp;
                        vlessConstruct(node, XRAY_DEFAULT_GROUP, ps, server, port, type, id, aid, net, "auto", flow, mode, path,
                                       host, "", tls, pbk, sid, fp, sni, alpnList, packet_encoding, udp, tribool(), tribool(),
                                       tribool(), underlying_proxy, v2ray_http_upgrade, encryption, ip_version, xudp_flag,
                                       packet_addr_flag,
                                       ech_enable_flag, ech_config, ws_max_early_data, ws_early_data_header_name,
                                       v2ray_http_upgrade_fast_open_flag);
                        {
                            // TLS 伪装层选项透传（与传输层无关，所有 vless 节点适用）
                            rapidjson::Document td;
                            td.SetObject();
                            addMihomoTlsOpts(singleproxy, td, td.GetAllocator());
                            if (!td.ObjectEmpty()) {
                                rapidjson::StringBuffer tbuf;
                                rapidjson::Writer<rapidjson::StringBuffer> tw(tbuf);
                                td.Accept(tw);
                                node.MihomoTlsOpts = tbuf.GetString();
                            }
                        }
                        if (net == "xhttp") {
                            // 此处 extra 与 downloadSettings 均为空，不会失败
                            (void) assignXhttpFields(node, xhttp_mode, "", "");
                            node.XhttpHeaders = xhttp_headers_json;
                            if (!xhttp_no_grpc_header.is_undef())
                                node.XhttpNoGrpcHeader = xhttp_no_grpc_header;
                            node.XhttpPaddingBytes = xhttp_padding_bytes;
                            node.XhttpScMaxEachPostBytes = xhttp_sc_max_post;
                            node.XhttpReuseSettings = xhttp_reuse_json;
                            node.XhttpClashOpts = xhttp_clash_opts;
                            if (!xhttp_clash_download.empty())
                                node.XhttpDownload = xhttp_clash_download;
                        }
                        if (net == "grpc") {
                            node.GRPCMaxConnections = grpc_max_connections;
                            node.GRPCMinStreams = grpc_min_streams;
                            node.GRPCMaxStreams = grpc_max_streams;
                        }
                    }
                    break;
                case "hysteria"_hash:
                    group = HYSTERIA_DEFAULT_GROUP;
                    singleproxy["auth_str"] >> auth;
                    if (auth.empty()) {
                        singleproxy["auth-str"] >> auth;
                        if (auth.empty()) {
                            singleproxy["password"] >> auth;
                        }
                    }
                    singleproxy["up"] >> up;
                    singleproxy["down"] >> down;
                    singleproxy["obfs"] >> obfsParam;
                    singleproxy["protocol"] >> type;
                    singleproxy["sni"] >> host;
                    singleproxy["alpn"][0] >> alpn;
                    singleproxy["alpn"] >> alpnList;
                    // 原实现误把 protocol 字段读进 insecure；导出侧以 "1" 为真值
                    insecure = safe_as<bool>(singleproxy["insecure"]) ? "1" : "";
                    singleproxy["ports"] >> ports;
                    sni = host;
                    {
                        // 新增 mihomo 参数读取
                        std::string fingerprint_val, ca_val, ca_str_val;
                        uint32_t recv_window_conn_val = 0, recv_window_val = 0;
                        std::string hop_interval_val;
                        tribool disable_mtu_discovery_flag, fast_open_flag;

                        singleproxy["fingerprint"] >>= fingerprint_val;
                        singleproxy["ca"] >>= ca_val;
                        singleproxy["ca-str"] >>= ca_str_val;
                        if (singleproxy["recv-window-conn"].IsDefined()) {
                            recv_window_conn_val = safe_as<uint32_t>(singleproxy["recv-window-conn"]);
                        }
                        if (singleproxy["recv-window"].IsDefined()) {
                            recv_window_val = safe_as<uint32_t>(singleproxy["recv-window"]);
                        }
                        if (singleproxy["disable-mtu-discovery"].IsDefined()) {
                            disable_mtu_discovery_flag = safe_as<std::string>(singleproxy["disable-mtu-discovery"]) == "true";
                        }
                        // mihomo 的 hop-interval 是字符串，可写范围 "20-40"，按整数读会抛异常
                        singleproxy["hop-interval"] >>= hop_interval_val;
                        if (singleproxy["fast-open"].IsDefined()) {
                            fast_open_flag = safe_as<std::string>(singleproxy["fast-open"]) == "true";
                        }

                        hysteriaConstruct(node, group, ps, server, port, type, auth, "", host, up, down, alpn, obfsParam,
                                          insecure, ports, sni, udp, tfo, scv, tribool(), underlying_proxy,
                                          fingerprint_val, ca_val, ca_str_val, recv_window_conn_val, recv_window_val,
                                          disable_mtu_discovery_flag, hop_interval_val, fast_open_flag);
                    }
                    break;
                case "hysteria2"_hash:
                    group = HYSTERIA2_DEFAULT_GROUP;
                    singleproxy["password"] >>= password;
                    if (password.empty())
                        singleproxy["auth"] >>= password;
                    if (singleproxy["up"].IsDefined() && !singleproxy["up"].IsNull()) {
                        singleproxy["up"] >>= up;
                        if (up.empty()) {
                            try {
                                up = singleproxy["up"].as<std::string>();
                            } catch (const YAML::BadConversion& e) {
                            }
                        }
                    }
                    if (singleproxy["down"].IsDefined() && !singleproxy["down"].IsNull()) {
                        singleproxy["down"] >>= down;
                        if (down.empty()) {
                            try {
                                down = singleproxy["down"].as<std::string>();
                            } catch (const YAML::BadConversion& e) {
                            }
                        }
                    }
                    singleproxy["obfs"] >>= obfsParam;
                    singleproxy["obfs-password"] >>= obfsPassword;
                    singleproxy["sni"] >>= host;
                    singleproxy["alpn"][0] >>= alpn;
                    singleproxy["ports"] >> ports;
                    sni = host;
                    {
                        // 新增 mihomo 参数读取
                        std::string mport_val, fingerprint_val, ca_val, ca_str_val;
                        uint32_t cwnd_val = 0;
                        std::string hop_interval_val;
                        uint64_t init_stream_recv_window = 0, max_stream_recv_window = 0;
                        uint64_t init_conn_recv_window = 0, max_conn_recv_window = 0;

                        singleproxy["mport"] >>= mport_val;
                        singleproxy["fingerprint"] >>= fingerprint_val;
                        singleproxy["ca"] >>= ca_val;
                        singleproxy["ca-str"] >>= ca_str_val;
                        if (singleproxy["cwnd"].IsDefined()) {
                            cwnd_val = safe_as<uint32_t>(singleproxy["cwnd"]);
                        }
                        singleproxy["hop-interval"] >>= hop_interval_val;
                        if (singleproxy["initial-stream-receive-window"].IsDefined()) {
                            init_stream_recv_window = safe_as<uint64_t>(singleproxy["initial-stream-receive-window"]);
                        }
                        if (singleproxy["max-stream-receive-window"].IsDefined()) {
                            max_stream_recv_window = safe_as<uint64_t>(singleproxy["max-stream-receive-window"]);
                        }
                        if (singleproxy["initial-connection-receive-window"].IsDefined()) {
                            init_conn_recv_window = safe_as<uint64_t>(singleproxy["initial-connection-receive-window"]);
                        }
                        if (singleproxy["max-connection-receive-window"].IsDefined()) {
                            max_conn_recv_window = safe_as<uint64_t>(singleproxy["max-connection-receive-window"]);
                        }

                        hysteria2Construct(node, group, ps, server, port, password, host, up, down, alpn, obfsParam,
                                           obfsPassword, sni, public_key, ports, udp, tfo, scv, underlying_proxy,
                                           mport_val, fingerprint_val, ca_val, ca_str_val, cwnd_val, hop_interval_val,
                                           init_stream_recv_window, max_stream_recv_window,
                                           init_conn_recv_window, max_conn_recv_window);
                    }
                    break;
                case "tuic"_hash:
                    group = TUIC_DEFAULT_GROUP;
                    uint16_t request_timeout;
                    singleproxy["password"] >>= password;
                    singleproxy["uuid"] >>= id;
                    singleproxy["congestion-controller"] >>= congestion_control;
                    singleproxy["udp-relay-mode"] >>= udp_relay_mode;
                    singleproxy["sni"] >>= sni;
                    if (!singleproxy["alpn"].IsNull()) {
                        singleproxy["alpn"][0] >>= alpn;
                    }
                    singleproxy["disable-sni"] >>= disableSni;
                    singleproxy["reduce-rtt"] >>= reduceRtt;
                    singleproxy["token"] >>= token;
                    singleproxy["request-timeout"] >>= request_timeout;
                    tuicConstruct(node, TUIC_DEFAULT_GROUP, ps, server, port, password, congestion_control, alpn, sni, id,
                                  udp_relay_mode, token,
                                  tribool(),
                                  tribool(), scv, reduceRtt, disableSni, request_timeout, underlying_proxy);

                    break;
                case "anytls"_hash: {
                    group = ANYTLS_DEFAULT_GROUP;
                    singleproxy["password"] >>= password;
                    singleproxy["sni"] >>= sni;

                    // 遍历全部 alpn 元素，原实现只取前两个会截断
                    if (!singleproxy["alpn"].IsNull()) {
                        for (std::size_t ai = 0; ai < singleproxy["alpn"].size(); ai++) {
                            if (!singleproxy["alpn"][ai].IsNull()) {
                                std::string a;
                                singleproxy["alpn"][ai] >>= a;
                                alpns.push_back(a);
                            }
                        }
                    }
                    // mihomo AnyTLS 用 client-fingerprint（uTLS 指纹），非 fingerprint
                    singleproxy["client-fingerprint"] >>= fingerprint;
                    // 缺省键须保留 mihomo 默认值(30/30/0)；不能直接 >>=，
                    // 因为 safe_as 对未定义键返回 0，会把默认值覆盖成 0
                    uint16_t idle_check = 30, idle_timeout = 30, min_idle = 0;
                    if (singleproxy["idle-session-check-interval"].IsDefined() && !singleproxy["idle-session-check-interval"].IsNull())
                        idle_check = safe_as<uint16_t>(singleproxy["idle-session-check-interval"]);
                    if (singleproxy["idle-session-timeout"].IsDefined() && !singleproxy["idle-session-timeout"].IsNull())
                        idle_timeout = safe_as<uint16_t>(singleproxy["idle-session-timeout"]);
                    if (singleproxy["min-idle-session"].IsDefined() && !singleproxy["min-idle-session"].IsNull())
                        min_idle = safe_as<uint16_t>(singleproxy["min-idle-session"]);
                    anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, ps, port, password, server, alpns, fingerprint, sni,
                                    udp,
                                    tribool(), scv, tribool(), underlying_proxy, idle_check, idle_timeout, min_idle);
                    break;
                }
                case "mieru"_hash:
                    group = MIERU_DEFAULT_GROUP;
                    singleproxy["password"] >>= password;
                    singleproxy["username"] >>= user;
                    singleproxy["port-range"] >>= ports;
                    if (!singleproxy["multiplexing"].IsNull()) {
                        singleproxy["multiplexing"] >>= multiplexing;
                    }
                    transfer_protocol = "TCP";
                    if (!singleproxy["transport"].IsNull()) {
                        singleproxy["transport"] >>= transfer_protocol;
                    }
                    mieruConstruct(node, MIERU_DEFAULT_GROUP, ps, port, password, server, ports, user, multiplexing,
                                   transfer_protocol,
                                   udp,
                                   tribool(), scv, tribool(), underlying_proxy);
                    singleproxy["handshake-mode"] >>= node.HandshakeMode;
                    singleproxy["traffic-pattern"] >>= node.TrafficPattern;
                    break;
                case "tailscale"_hash: {
                    // mihomo 专属出站，其他客户端无对应协议，故不拆字段，整节点原样透传：
                    // 官方文档增减字段时无需改这里。
                    node.Type = ProxyType::Tailscale;
                    node.Group = TAILSCALE_DEFAULT_GROUP;
                    node.Remark = ps;
                    node.UDP = udp;
                    node.UnderlyingProxy = underlying_proxy;
                    YAML::Node opts = YAML::Clone(singleproxy);
                    opts.remove("name");
                    node.TailscaleOpts = YAML::Dump(opts);
                    break;
                }
                default:
                    continue;
            }

            // Keep the Mihomo-only options that do not fit the shared transport fields.
            if (singleproxy["smux"].IsMap())
                node.MihomoSmux = YAML::Dump(singleproxy["smux"]);
            if (node.TransferProtocol == "ws") {
                const Node headers = singleproxy["ws-opts"].IsMap()
                                         ? singleproxy["ws-opts"]["headers"]
                                         : singleproxy["ws-headers"];
                if (headers.IsMap())
                    node.WsHeaders = YAML::Dump(headers);
            } else if (node.TransferProtocol == "grpc") {
                singleproxy["grpc-opts"]["grpc-user-agent"] >>= node.GRPCUserAgent;
                if (singleproxy["grpc-opts"]["ping-interval"].IsDefined())
                    node.GRPCPingInterval = safe_as<uint32_t>(singleproxy["grpc-opts"]["ping-interval"]);
            }

            // TLS 证书类字段：mihomo 的 VlessOption/VmessOption/TrojanOption/AnyTLSOption
            // 都有。fingerprint 是服务器证书 pinning（SHA256），与 client-fingerprint 的
            // uTLS 浏览器指纹是两个独立字段，切勿混用。
            // 放在 construct 之后赋值，避免被构造函数覆盖。
            switch (node.Type) {
                case ProxyType::VLESS:
                case ProxyType::VMess:
                case ProxyType::Trojan:
                case ProxyType::AnyTLS:
                    singleproxy["fingerprint"] >>= node.CertFingerprint;
                    singleproxy["certificate"] >>= node.Certificate;
                    singleproxy["private-key"] >>= node.PrivateKeyPem;
                    // VMess 分支此前完全不读 client-fingerprint（VLESS/Trojan 经 fp 参数读），
                    // 导致 clash→clash 丢失该字段。用条件读取避免键缺失时清空已有值。
                    if (singleproxy["client-fingerprint"].IsDefined())
                        singleproxy["client-fingerprint"] >>= node.ClientFingerprint;
                    break;
                case ProxyType::Shadowsocks:
                    // shadow-tls/restls 的 uTLS 指纹取自 ss 节点顶层，丢了会退回 Go 默认 ClientHello
                    singleproxy["client-fingerprint"] >>= node.ClientFingerprint;
                    break;
                default:
                    break;
            }

            node.Id = index;
            nodes.emplace_back(std::move(node));
            index++;
        } catch (const std::exception &e) {
            writeLog(0, "Skipping Clash node #" + std::to_string(i + 1) + ": " + e.what(), LOG_LEVEL_WARNING);
        }
    }
}

void explodeStdVMess(std::string vmess, Proxy &node) {
    std::string add, port, type, id, aid, net, path, host, tls, remarks;
    std::string addition;
    vmess = vmess.substr(8);
    string_size pos;

    extractRemark(vmess, remarks);
    const std::string stdvmess_matcher =
            R"(^([a-z]+)(?:\+([a-z]+))?:([\da-f]{4}(?:[\da-f]{4}-){4}[\da-f]{12})-(\d+)@(.+):(\d+)(?:\/?\?(.*))?$)";
    if (regGetMatch(vmess, stdvmess_matcher, 8, 0, &net, &tls, &id, &aid, &add, &port, &addition))
        return;

    switch (hash_(net)) {
        case "tcp"_hash:
        case "kcp"_hash:
            type = getUrlArg(addition, "type");
            break;
        case "http"_hash:
        case "ws"_hash:
            host = getUrlArg(addition, "host");
            path = getUrlArg(addition, "path");
            break;
        case "quic"_hash:
            type = getUrlArg(addition, "security");
            host = getUrlArg(addition, "type");
            path = getUrlArg(addition, "key");
            break;
        default:
            return;
    }

    if (remarks.empty())
        remarks = add + ":" + port;
    std::vector<std::string> alpnList = getUrlAlpnList(addition);
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, "auto", path, host, "", tls, "",
                   alpnList);
}


void explodeStdHysteria(std::string hysteria, Proxy &node) {
    std::string add, port, type, auth, host, insecure, up, down, alpn, obfsParam, remarks, auth_str, sni;
    std::string addition;
    hysteria = hysteria.substr(11);
    string_size pos;

    extractRemark(hysteria, remarks);
    const std::string stdhysteria_matcher = R"(^(.*)[:](\d+)[?](.*)$)";
    if (regGetMatch(hysteria, stdhysteria_matcher, 4, 0, &add, &port, &addition))
        return;
    type = getUrlArg(addition, "protocol");
    auth = getUrlArg(addition, "auth");
    auth_str = getUrlArg(addition, "auth_str");
    host = getUrlArg(addition, "peer");
    insecure = getUrlArg(addition, "insecure");
    up = getUrlArg(addition, "upmbps");
    down = getUrlArg(addition, "downmbps");
    alpn = getUrlAlpn(addition);
    obfsParam = getUrlArg(addition, "obfsParam");
    sni = getUrlArg(addition, "peer");

    if (remarks.empty())
        remarks = add + ":" + port;
    hysteriaConstruct(node, HYSTERIA_DEFAULT_GROUP, remarks, add, port, type, auth, auth_str, host, up, down, alpn,
                      obfsParam,
                      insecure, "", sni);
    return;
}

void explodeStdMieru(std::string mieru, Proxy &node) {
    std::string username, password, host, port, ports, profile, protocol, multiplexing, mtu, remarks;
    std::string addition;
    tribool udp, tfo, scv, tls13;

    // 去除前缀
    string_size pos;

    // 提取 remarks
    extractRemark(mieru, remarks);

    // 提取参数
    pos = mieru.rfind("?");
    if (pos != mieru.npos) {
        addition = mieru.substr(pos + 1);
        mieru.erase(pos);
    }

    // 账号密码@host
    if (regGetMatch(mieru, R"(^(.*?):(.*?)@(.*)$)", 4, 0, &username, &password, &host))
        return;
    username = decodeUserinfo(username);
    password = decodeUserinfo(password);

    // 提取端口（port=多个情况）。规范允许 port/protocol 多次出现且按位置配对，
    // getUrlArg 取最后一次出现，二者恰好仍是一对；mihomo 单节点也只接受一组。
    port = getUrlArg(addition, "port");
    // 非规范写法 user:pass@host:port 兜底
    if (port.empty()) {
        string_size colon = host.rfind(':');
        if (colon != std::string::npos && host.find(']', colon) == std::string::npos) {
            port = host.substr(colon + 1);
            host.erase(colon);
        }
    }
    // mihomo 要求 port 或 port-range 必有其一，缺了会让整份配置加载失败
    if (to_int(port, 0) <= 0)
        return;
    if (port.find('-') != std::string::npos) {
        ports = port;
    }
    // 提取协议（多个 protocol）
    protocol = getUrlArg(addition, "protocol");

    multiplexing = getUrlArg(addition, "multiplexing");
    mtu = getUrlArg(addition, "mtu");

    if (remarks.empty())
        remarks = host;

    mieruConstruct(node, "MieruGroup", remarks, port,
                   password, host, ports, username, multiplexing, protocol,
                   udp, tfo, scv, tls13, "");
    node.HandshakeMode = getUrlArg(addition, "handshake-mode");
    node.TrafficPattern = decodeUserinfo(getUrlArg(addition, "traffic-pattern"));
}

void explodeStdHysteria2(std::string hysteria2, Proxy &node) {
    std::string add, port, password, host, insecure, up, down, alpn, obfsParam, obfsPassword, remarks, sni, ports;
    std::string addition;
    tribool scv;
    hysteria2 = hysteria2.substr(12);
    string_size pos;

    extractRemark(hysteria2, remarks);

    pos = hysteria2.rfind("?");
    if (pos != hysteria2.npos) {
        addition = hysteria2.substr(pos + 1);
        hysteria2.erase(pos);
    }

    // 端口段放宽为 [\d,\-]+ 以接受端口跳跃写法（host:40000-50000 或 host:443,40000-50000），
    // 否则此类分享链接会解析失败被整体丢弃。
    if (strFind(hysteria2, "@")) {
        if (regGetMatch(hysteria2, R"(^(.*?)@(.*)[:]([\d,\-]+)$)", 4, 0, &password, &add, &port))
            return;
    } else {
        password = getUrlArg(addition, "password");
        if (password.empty())
            return;

        if (!strFind(hysteria2, ":"))
            return;

        if (regGetMatch(hysteria2, R"(^(.*)[:]([\d,\-]+)$)", 3, 0, &add, &port))
            return;
    }
    // 密码可能被 URL 编码（含特殊字符时），需解码还原
    password = decodeUserinfo(password);

    scv = getUrlArg(addition, "insecure");
    up = getUrlArg(addition, "up");
    down = getUrlArg(addition, "down");
    alpn = getUrlAlpn(addition);
    obfsParam = getUrlArg(addition, "obfs");
    obfsPassword = urlDecode(getUrlArg(addition, "obfs-password"));
    host = getUrlArg(addition, "sni");
    sni = getUrlArg(addition, "sni");
    ports = getUrlArg(addition, "ports");
    // v2rayN / NekoBox 的分享链接用 mport 表示端口跳跃
    if (ports.empty())
        ports = urlDecode(getUrlArg(addition, "mport"));
    // authority 中的端口段若为范围/列表，作为端口跳跃保留到 ports，基准端口取首个端口
    if (port.find_first_of(",-") != std::string::npos) {
        if (ports.empty())
            ports = port;
        port = port.substr(0, port.find_first_of(",-"));
    }
    if (remarks.empty())
        remarks = add + ":" + port;

    hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remarks, add, port, password, host, up, down, alpn, obfsParam,
                       obfsPassword, host, "", ports, tribool(), tribool(), scv);
    node.CertFingerprint = urlDecode(getUrlArg(addition, "pinSHA256"));
    return;
}


void explodeStdVless(std::string vless, Proxy &node) {
    std::string add, port, type, id, aid, net, flow, pbk, sid, fp, mode, path, host, tls, remarks, sni;
    std::string xhttp_mode, xhttp_extra, xhttp_download_settings, xhttp_padding_bytes;
    std::string addition;
    vless = vless.substr(8);
    string_size pos;

    extractRemark(vless, remarks);
    const std::string stdvless_matcher =
            R"(^([\da-fA-F]{8}-[\da-fA-F]{4}-[\da-fA-F]{4}-[\da-fA-F]{4}-[\da-fA-F]{12})@\[?([\d\-a-zA-Z:.]+)\]?:(\d+)(?:\/?\?(.*))?$)";
    if (regGetMatch(vless, stdvless_matcher, 5, 0, &id, &add, &port, &addition))
        return;

    tls = getUrlArg(addition, "security");
    net = getUrlArg(addition, "type");
    flow = getUrlArg(addition, "flow");
    pbk = getUrlArg(addition, "pbk");
    sid = getUrlArg(addition, "sid");
    fp = getUrlArg(addition, "fp");
    const bool spiderXPresent = startsWith(addition, "spx=") ||
                                addition.find("&spx=") != std::string::npos;
    std::string packet_encoding = getUrlArg(addition, "packet-encoding");
    std::string encryption = getUrlArg(addition, "encryption");
    if (strFind(encryption, "%"))
        encryption = urlDecode(encryption);
    std::vector<std::string> alpnList = getUrlAlpnList(addition);
    // 缺省 type 按分享链接惯例视为 tcp（mihomo convert/v.go 同样是
    // `if network == "" { network = "tcp" }`）；未知 type 也回退而不是丢弃整个
    // 节点——mihomo 运行时对未知 network 同为 `default: // default tcp network`。
    switch (hash_(net)) {
        default:
            net = "tcp";
            [[fallthrough]];
        case "tcp"_hash:
        case "ws"_hash:
        case "h2"_hash:
            type = getUrlArg(addition, "headerType");
            // host 用作 WS/H2 的 Host 头，必须取 host 参数；
            // TLS SNI 由下方 sni 变量单独提取，二者不可混用，
            // 否则链接同时带 host= 和 sni= 时 Host 头会被 SNI 覆盖导致握手失败。
            host = getUrlArg(addition, "host");
            if (host.empty())
                host = getUrlArg(addition, "sni");
            path = getUrlArg(addition, "path");
            break;
        case "xhttp"_hash: // 新增对 type=xhttp 的支持
            // 空 host 必须回退到 sni，不能直接落到服务器地址：Xray 的 xhttp 拨号按
            // Host → tls.ServerName → reality.ServerName → 目标地址 依次回退
            // (transport/internet/splithttp/dialer.go)，mihomo 的 XHTTPOpts.Host →
            // ServerName → Server 与之一致。跳过 SNI 这一级会让 Host 头与服务端
            // 从原生客户端看到的值不符。
            host = getUrlArg(addition, "host");
            if (host.empty())
                host = getUrlArg(addition, "sni");
            path = getUrlArg(addition, "path");
            xhttp_mode = getUrlArg(addition, "mode");
            xhttp_extra = getUrlArg(addition, "extra");
            xhttp_padding_bytes = urlDecode(getUrlArg(addition, "x_padding_bytes"));
            xhttp_download_settings = getUrlArg(addition, "downloadSettings");
            if (!xhttp_extra.empty())
                xhttp_extra = urlDecode(xhttp_extra);
            if (!xhttp_download_settings.empty())
                xhttp_download_settings = urlDecode(xhttp_download_settings);
            break;
        case "grpc"_hash:
            host = getUrlArg(addition, "sni");
            path = getUrlArg(addition, "serviceName");
            mode = getUrlArg(addition, "mode");
            break;
        case "quic"_hash:
            type = getUrlArg(addition, "headerType");
            host = getUrlArg(addition, strFind(addition, "sni") ? "sni" : "quicSecurity");
            path = getUrlArg(addition, "key");
            break;
    }
    if (remarks.empty())
        remarks = add + ":" + port;
    sni = getUrlArg(addition, "sni");
    vlessConstruct(node, XRAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, "auto", flow, mode, path, host, "",
                   tls, pbk, sid, fp, sni, alpnList, packet_encoding, tribool(), tribool(), tribool(),
                   tribool(), "", tribool(), encryption);
    node.SpiderXPresent = spiderXPresent;
    if (spiderXPresent)
        node.SpiderX = urlDecode(getUrlArg(addition, "spx"));
    if (net == "xhttp") {
        // VLESS URI 来源：保留对 mihomo 旧链接别名的兼容
        if (!assignXhttpFields(node, xhttp_mode, xhttp_extra, xhttp_download_settings, true)) {
            writeLog(0, "Skipping link: invalid downloadSettings", LOG_LEVEL_WARNING);
            // 必须清掉 Type：vlessConstruct 已把它设为 VLESS，而 explodeSub 仅以
            // Type == Unknown 判断是否丢弃，否则这里的 return 拦不住外层
            node.Type = ProxyType::Unknown;
            return;
        }
        if (node.XhttpPaddingBytes.empty())
            node.XhttpPaddingBytes = xhttp_padding_bytes;
    }
    return;
}

void explodeShadowrocket(std::string rocket, Proxy &node) {
    std::string add, port, type, id, aid, net = "tcp", path, host, tls, cipher, remarks;
    std::string obfs; //for other style of link
    std::string addition;
    rocket = rocket.substr(8);

    string_size pos = rocket.find('?');
    addition = rocket.substr(pos + 1);
    rocket.erase(pos);

    if (regGetMatch(urlSafeBase64Decode(rocket), "(.*?):(.*)@(.*):(.*)", 5, 0, &cipher, &id, &add, &port))
        return;
    if (port == "0")
        return;
    remarks = urlDecode(getUrlArg(addition, "remarks"));
    obfs = getUrlArg(addition, "obfs");
    if (!obfs.empty()) {
        if (obfs == "websocket") {
            net = "ws";
            host = getUrlArg(addition, "obfsParam");
            path = getUrlArg(addition, "path");
        }
    } else {
        net = getUrlArg(addition, "network");
        host = getUrlArg(addition, "wsHost");
        path = getUrlArg(addition, "wspath");
    }
    tls = getUrlArg(addition, "tls") == "1" ? "tls" : "";
    aid = getUrlArg(addition, "aid");

    if (aid.empty())
        aid = "0";

    if (remarks.empty())
        remarks = add + ":" + port;
    std::vector<std::string> alpnList = getUrlAlpnList(addition);
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, "",
                   alpnList);
}

void explodeKitsunebi(std::string kit, Proxy &node) {
    std::string add, port, type, id, aid = "0", net = "tcp", path, host, tls, cipher = "auto", remarks;
    std::string addition;
    string_size pos;
    kit = kit.substr(9);

    pos = kit.find('#');
    if (pos != std::string::npos) {
        remarks = kit.substr(pos + 1);
        kit = kit.substr(0, pos);
    }

    pos = kit.find('?');
    addition = kit.substr(pos + 1);
    kit = kit.substr(0, pos);

    if (regGetMatch(kit, "(.*?)@(.*):(.*)", 4, 0, &id, &add, &port))
        return;
    pos = port.find('/');
    if (pos != std::string::npos) {
        path = port.substr(pos);
        port.erase(pos);
    }
    if (port == "0")
        return;
    net = getUrlArg(addition, "network");
    tls = getUrlArg(addition, "tls") == "true" ? "tls" : "";
    host = getUrlArg(addition, "ws.host");

    if (remarks.empty())
        remarks = add + ":" + port;
    std::vector<std::string> alpnList = getUrlAlpnList(addition);
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, "",
                   alpnList);
}

// peer = (public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = engage.cloudflareclient.com:2408, client-id = 139/184/125),(public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint = engage.cloudflareclient.com:2408)
void parsePeers(Proxy &node, const std::string &data) {
    auto peers = regGetAllMatch(data, R"(\((.*?)\))", true);
    if (peers.empty())
        return;
    auto peer = peers[0];
    auto peerdata = regGetAllMatch(peer, R"(([a-z-]+) ?= ?([^" ),]+|".*?"),? ?)", true);
    if (peerdata.size() % 2 != 0)
        return;
    for (size_t i = 0; i < peerdata.size(); i += 2) {
        auto key = peerdata[i];
        auto val = peerdata[i + 1];
        switch (hash_(key)) {
            case "public-key"_hash:
                node.PublicKey = val;
                break;
            case "endpoint"_hash:
                node.Hostname = val.substr(0, val.rfind(':'));
                node.Port = to_int(val.substr(val.rfind(':') + 1));
                break;
            case "client-id"_hash:
                node.ClientId = val;
                break;
            case "allowed-ips"_hash:
                node.AllowedIPs = trimOf(val, '"');
                break;
            default:
                break;
        }
    }
}

bool explodeSurge(std::string surge, std::vector<Proxy> &nodes) {
    std::multimap<std::string, std::string> proxies;
    uint32_t i, index = nodes.size();
    INIReader ini;

    /*
    if(!strFind(surge, "[Proxy]"))
        return false;
    */

    ini.store_isolated_line = true;
    ini.keep_empty_section = false;
    ini.allow_dup_section_titles = true;
    ini.set_isolated_items_section("Proxy");
    ini.add_direct_save_section("Proxy");
    if (surge.find("[Proxy]") != surge.npos)
        surge = regReplace(surge, R"(^[\S\s]*?\[)", "[", false);
    ini.parse(surge);

    if (!ini.section_exist("Proxy"))
        return false;
    ini.enter_section("Proxy");
    ini.get_items(proxies);

    const std::string proxystr = "(.*?)\\s*=\\s*(.*)";

    for (auto &x: proxies) {
        std::string remarks, server, port, method, username, password, sni; //common
        std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, mod_url, mod_md5; //ss
        std::string id, net, tls, host, edge, path, fp; //v2
        std::string protocol, protoparam; //ssr
        std::string section, ip, ipv6, private_key, public_key, mtu, test_url, client_id, peer, keepalive; //wireguard
        string_array dns_servers;
        string_multimap wireguard_config;
        std::string version, aead = "1";
        std::string itemName, itemVal, config;
        std::vector<std::string> configs, vArray, headers, header;
        tribool udp, tfo, scv, tls13;
        Proxy node;

        /*
        remarks = regReplace(x.second, proxystr, "$1");
        configs = split(regReplace(x.second, proxystr, "$2"), ",");
        */
        regGetMatch(x.second, proxystr, 3, 0, &remarks, &config);
        configs = split(config, ",");
        if (configs.size() < 3)
            continue;
        switch (hash_(configs[0])) {
            case "direct"_hash:
            case "reject"_hash:
            case "reject-tinygif"_hash:
                continue;
            case "custom"_hash: //surge 2 style custom proxy
                //remove module detection to speed up parsing and compatible with broken module
                /*
                mod_url = trim(configs[5]);
                if(parsedMD5.count(mod_url) > 0)
                {
                    mod_md5 = parsedMD5[mod_url]; //read calculated MD5 from map
                }
                else
                {
                    mod_md5 = getMD5(webGet(mod_url)); //retrieve module and calculate MD5
                    parsedMD5.insert(std::pair<std::string, std::string>(mod_url, mod_md5)); //save unrecognized module MD5 to map
                }
                */

                //if(mod_md5 == modSSMD5) //is SSEncrypt module
            {
                if (configs.size() < 5)
                    continue;
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;
                method = trim(configs[3]);
                password = trim(configs[4]);

                for (i = 6; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() < 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "obfs"_hash:
                            plugin = "simple-obfs";
                            pluginopts_mode = itemVal;
                            break;
                        case "obfs-host"_hash:
                            pluginopts_host = itemVal;
                            break;
                        case "udp-relay"_hash:
                            udp = itemVal;
                            break;
                        case "tfo"_hash:
                            tfo = itemVal;
                            break;
                        case "shadow-tls-sni"_hash:
                        case "shadow-tls-password"_hash:
                        case "shadow-tls-version"_hash:
                            port = "0";
                            break;
                        default:
                            continue;
                    }
                }
                if (port == "0")
                    continue;
                if (!plugin.empty()) {
                    pluginopts = "obfs=" + pluginopts_mode;
                    pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
                }

                ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp,
                            tfo, scv);
            }
            //else
            //    continue;
            break;
            case "ss"_hash: //surge 3 style ss proxy
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;

                for (i = 3; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() < 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "encrypt-method"_hash:
                            method = itemVal;
                            break;
                        case "password"_hash:
                            password = itemVal;
                            break;
                        case "obfs"_hash:
                            plugin = "simple-obfs";
                            pluginopts_mode = itemVal;
                            break;
                        case "obfs-host"_hash:
                            pluginopts_host = itemVal;
                            break;
                        case "udp-relay"_hash:
                            udp = itemVal;
                            break;
                        case "tfo"_hash:
                            tfo = itemVal;
                            break;
                        case "shadow-tls-sni"_hash:
                        case "shadow-tls-password"_hash:
                        case "shadow-tls-version"_hash:
                            port = "0";
                            break;
                        default:
                            continue;
                    }
                }
                if (port == "0")
                    continue;
                if (!plugin.empty()) {
                    pluginopts = "obfs=" + pluginopts_mode;
                    pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
                }

                ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp,
                            tfo, scv);
                break;
            case "socks5"_hash: //surge 3 style socks5 proxy
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;
                if (configs.size() >= 5) {
                    username = trim(configs[3]);
                    password = trim(configs[4]);
                }
                for (i = 5; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() < 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "udp-relay"_hash:
                            udp = itemVal;
                            break;
                        case "tfo"_hash:
                            tfo = itemVal;
                            break;
                        case "skip-cert-verify"_hash:
                            scv = itemVal;
                            break;
                        default:
                            continue;
                    }
                }
                socksConstruct(node, SOCKS_DEFAULT_GROUP, remarks, server, port, username, password, udp, tfo, scv);
                break;
            case "vmess"_hash: //surge 4 style vmess proxy
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;
                net = "tcp";
                method = "auto";

                for (i = 3; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "username"_hash:
                            id = itemVal;
                            break;
                        case "ws"_hash:
                            net = itemVal == "true" ? "ws" : "tcp";
                            break;
                        case "tls"_hash:
                            tls = itemVal == "true" ? "tls" : "";
                            break;
                        case "ws-path"_hash:
                            path = itemVal;
                            break;
                        case "obfs-host"_hash:
                            host = itemVal;
                            break;
                        case "ws-headers"_hash:
                            headers = split(itemVal, "|");
                            for (auto &y: headers) {
                                header = split(trim(y), ":");
                                if (header.size() != 2)
                                    continue;
                                else if (regMatch(header[0], "(?i)host"))
                                    host = trimQuote(header[1]);
                                else if (regMatch(header[0], "(?i)edge"))
                                    edge = trimQuote(header[1]);
                            }
                            break;
                        case "udp-relay"_hash:
                            udp = itemVal;
                            break;
                        case "tfo"_hash:
                            tfo = itemVal;
                            break;
                        case "skip-cert-verify"_hash:
                            scv = itemVal;
                            break;
                        case "tls13"_hash:
                            tls13 = itemVal;
                            break;
                        case "vmess-aead"_hash:
                            aead = itemVal == "true" ? "0" : "1";
                        default:
                            continue;
                    }
                }

                vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method, path, host,
                               edge, tls, "", std::vector<std::string>{}, udp, tfo, scv, tls13);
                break;
            case "http"_hash: //http proxy
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;
                for (i = 3; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() < 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "username"_hash:
                            username = itemVal;
                            break;
                        case "password"_hash:
                            password = itemVal;
                            break;
                        case "skip-cert-verify"_hash:
                            scv = itemVal;
                            break;
                        default:
                            continue;
                    }
                }
                httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password, false, tfo, scv);
                break;
            case "trojan"_hash: // surge 4 style trojan proxy
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;

                for (i = 3; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "password"_hash:
                            password = itemVal;
                            break;
                        case "sni"_hash:
                            host = itemVal;
                            sni = itemVal;
                            break;
                        case "udp-relay"_hash:
                            udp = itemVal;
                            break;
                        case "tfo"_hash:
                            tfo = itemVal;
                            break;
                        case "skip-cert-verify"_hash:
                            scv = itemVal;
                            break;
                        case "fingerprint"_hash:
                            fp = itemVal;
                            break;
                        default:
                            continue;
                    }
                }

                trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, "", host, "", fp, sni,
                                std::vector<std::string>{},
                                true,
                                udp,
                                tfo, scv);
                break;
            case "snell"_hash:
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;

                for (i = 3; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "psk"_hash:
                            password = itemVal;
                            break;
                        case "obfs"_hash:
                            plugin = itemVal;
                            break;
                        case "obfs-host"_hash:
                            host = itemVal;
                            break;
                        case "udp-relay"_hash:
                            udp = itemVal;
                            break;
                        case "tfo"_hash:
                            tfo = itemVal;
                            break;
                        case "skip-cert-verify"_hash:
                            scv = itemVal;
                            break;
                        case "version"_hash:
                            version = itemVal;
                            break;
                        default:
                            continue;
                    }
                }

                snellConstruct(node, SNELL_DEFAULT_GROUP, remarks, server, port, password, plugin, host,
                               to_int(version, 0), udp, tfo, scv);
                break;
            case "wireguard"_hash:
                for (i = 1; i < configs.size(); i++) {
                    vArray = split_first(trim(configs[i]), "=");
                    if (vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "section-name"_hash:
                            section = itemVal;
                            break;
                        case "test-url"_hash:
                            test_url = itemVal;
                            break;
                    }
                }
                if (section.empty())
                    continue;
                ini.get_items("WireGuard " + section, wireguard_config);
                if (wireguard_config.empty())
                    continue;

                for (auto &c: wireguard_config) {
                    itemName = trim(c.first);
                    itemVal = trim(c.second);
                    switch (hash_(itemName)) {
                        case "self-ip"_hash:
                            ip = itemVal;
                            break;
                        case "self-ip-v6"_hash:
                            ipv6 = itemVal;
                            break;
                        case "private-key"_hash:
                            private_key = itemVal;
                            break;
                        case "dns-server"_hash:
                            vArray = split(itemVal, ",");
                            for (auto &y: vArray)
                                dns_servers.emplace_back(trim(y));
                            break;
                        case "mtu"_hash:
                            mtu = itemVal;
                            break;
                        case "peer"_hash:
                            peer = itemVal;
                            break;
                        case "keepalive"_hash:
                            keepalive = itemVal;
                            break;
                    }
                }

                wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, "", "0", ip, ipv6, private_key, "", "", dns_servers,
                                   mtu, keepalive, test_url, "", udp, "");
                parsePeers(node, peer);
                break;
            case "anytls"_hash: //Surge style anytls proxy
                server = trim(configs[1]);
                port = trim(configs[2]);
                if (port == "0")
                    continue;

                for (i = 3; i < configs.size(); i++) {
                    vArray = split_first(configs[i], "=");
                    if (vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch (hash_(itemName)) {
                        case "password"_hash:
                            password = itemVal;
                            break;
                        case "sni"_hash:
                            sni = itemVal;
                            break;
                        case "skip-cert-verify"_hash:
                            scv = itemVal;
                            break;
                        case "fingerprint"_hash:
                            fp = itemVal;
                            break;
                        case "tls13"_hash:
                            tls13 = itemVal;
                            break;
                        default:
                            continue;
                    }
                }

                anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, port, password, server,
                                std::vector<std::string>{}, fp, sni,
                                udp, tribool(), scv, tribool(), "", 30, 30, 0);
                break;
            default:
                switch (hash_(remarks)) {
                    case "shadowsocks"_hash: //quantumult x style ss/ssr link
                        server = trim(configs[0].substr(0, configs[0].rfind(":")));
                        port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                        if (port == "0")
                            continue;

                        for (i = 1; i < configs.size(); i++) {
                            vArray = split_first(trim(configs[i]), "=");
                            if (vArray.size() != 2)
                                continue;
                            itemName = trim(vArray[0]);
                            itemVal = trim(vArray[1]);
                            switch (hash_(itemName)) {
                                case "method"_hash:
                                    method = itemVal;
                                    break;
                                case "password"_hash:
                                    password = itemVal;
                                    break;
                                case "tag"_hash:
                                    remarks = itemVal;
                                    break;
                                case "ssr-protocol"_hash:
                                    protocol = itemVal;
                                    break;
                                case "ssr-protocol-param"_hash:
                                    protoparam = itemVal;
                                    break;
                                case "obfs"_hash: {
                                    switch (hash_(itemVal)) {
                                        case "http"_hash:
                                        case "tls"_hash:
                                            plugin = "simple-obfs";
                                            pluginopts_mode = itemVal;
                                            break;
                                        case "wss"_hash:
                                            tls = "tls";
                                            [[fallthrough]];
                                        case "ws"_hash:
                                            pluginopts_mode = "websocket";
                                            plugin = "v2ray-plugin";
                                            break;
                                        default:
                                            pluginopts_mode = itemVal;
                                    }
                                    break;
                                }
                                case "obfs-host"_hash:
                                    pluginopts_host = itemVal;
                                    break;
                                case "obfs-uri"_hash:
                                    path = itemVal;
                                    break;
                                case "udp-relay"_hash:
                                    udp = itemVal;
                                    break;
                                case "fast-open"_hash:
                                    tfo = itemVal;
                                    break;
                                case "tls13"_hash:
                                    tls13 = itemVal;
                                    break;
                                default:
                                    continue;
                            }
                        }
                        if (remarks.empty())
                            remarks = server + ":" + port;
                        switch (hash_(plugin)) {
                            case "simple-obfs"_hash:
                                pluginopts = "obfs=" + pluginopts_mode;
                                if (!pluginopts_host.empty())
                                    pluginopts += ";obfs-host=" + pluginopts_host;
                                break;
                            case "v2ray-plugin"_hash:
                                if (pluginopts_host.empty() && !isIPv4(server) && !isIPv6(server))
                                    pluginopts_host = server;
                                pluginopts = "mode=" + pluginopts_mode;
                                if (!pluginopts_host.empty())
                                    pluginopts += ";host=" + pluginopts_host;
                                if (!path.empty())
                                    pluginopts += ";path=" + path;
                                pluginopts += ";" + tls;
                                break;
                        }

                        if (!protocol.empty()) {
                            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method,
                                         pluginopts_mode, password, pluginopts_host, protoparam, udp, tfo, scv);
                        } else {
                            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin,
                                        pluginopts, udp, tfo, scv, tls13);
                        }
                        break;
                    case "vmess"_hash: //quantumult x style vmess link
                        server = trim(configs[0].substr(0, configs[0].rfind(":")));
                        port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                        if (port == "0")
                            continue;
                        net = "tcp";

                        for (i = 1; i < configs.size(); i++) {
                            vArray = split_first(trim(configs[i]), "=");
                            if (vArray.size() != 2)
                                continue;
                            itemName = trim(vArray[0]);
                            itemVal = trim(vArray[1]);
                            switch (hash_(itemName)) {
                                case "method"_hash:
                                    method = itemVal;
                                    break;
                                case "password"_hash:
                                    id = itemVal;
                                    break;
                                case "tag"_hash:
                                    remarks = itemVal;
                                    break;
                                case "obfs"_hash:
                                    switch (hash_(itemVal)) {
                                        case "ws"_hash:
                                            net = "ws";
                                            break;
                                        case "over-tls"_hash:
                                            tls = "tls";
                                            break;
                                        case "wss"_hash:
                                            net = "ws";
                                            tls = "tls";
                                            break;
                                    }
                                    break;
                                case "obfs-host"_hash:
                                    host = itemVal;
                                    break;
                                case "obfs-uri"_hash:
                                    path = itemVal;
                                    break;
                                case "over-tls"_hash:
                                    tls = itemVal == "true" ? "tls" : "";
                                    break;
                                case "udp-relay"_hash:
                                    udp = itemVal;
                                    break;
                                case "fast-open"_hash:
                                    tfo = itemVal;
                                    break;
                                case "tls13"_hash:
                                    tls13 = itemVal;
                                    break;
                                case "aead"_hash:
                                    aead = itemVal == "true" ? "0" : "1";
                                default:
                                    continue;
                            }
                        }
                        if (remarks.empty())
                            remarks = server + ":" + port;

                        vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method,
                                       path, host, "", tls, "", std::vector<std::string>{}, udp, tfo, scv, tls13);
                        break;
                    case "vless"_hash: //quantumult x style vless link
                        server = trim(configs[0].substr(0, configs[0].rfind(":")));
                        port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                        if (port == "0")
                            continue;
                        net = "tcp";

                        for (i = 1; i < configs.size(); i++) {
                            vArray = split_first(trim(configs[i]), "=");
                            if (vArray.size() != 2)
                                continue;
                            itemName = trim(vArray[0]);
                            itemVal = trim(vArray[1]);
                            switch (hash_(itemName)) {
                                case "method"_hash:
                                    method = itemVal;
                                    break;
                                case "password"_hash:
                                    id = itemVal;
                                    break;
                                case "tag"_hash:
                                    remarks = itemVal;
                                    break;
                                case "obfs"_hash:
                                    switch (hash_(itemVal)) {
                                        case "ws"_hash:
                                            net = "ws";
                                            break;
                                        case "over-tls"_hash:
                                            tls = "tls";
                                            break;
                                        case "wss"_hash:
                                            net = "ws";
                                            tls = "tls";
                                            break;
                                    }
                                    break;
                                case "obfs-host"_hash:
                                    host = itemVal;
                                    break;
                                case "obfs-uri"_hash:
                                    path = itemVal;
                                    break;
                                case "over-tls"_hash:
                                    tls = itemVal == "true" ? "tls" : "";
                                    break;
                                case "udp-relay"_hash:
                                    udp = itemVal;
                                    break;
                                case "fast-open"_hash:
                                    tfo = itemVal;
                                    break;
                                case "tls13"_hash:
                                    tls13 = itemVal;
                                    break;
                                case "aead"_hash:
                                    aead = itemVal == "true" ? "0" : "1";
                                default:
                                    continue;
                            }
                        }
                        if (remarks.empty())
                            remarks = server + ":" + port;
                        vlessConstruct(node, XRAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method,
                                       "chrome", "", path, host, "",
                                       tls, "", "", fp, sni, std::vector<std::string>{}, "", udp, tfo, scv, tls13);
                        break;
                    case "trojan"_hash: //quantumult x style trojan link
                        server = trim(configs[0].substr(0, configs[0].rfind(':')));
                        port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                        if (port == "0")
                            continue;

                        for (i = 1; i < configs.size(); i++) {
                            vArray = split_first(trim(configs[i]), "=");
                            if (vArray.size() != 2)
                                continue;
                            itemName = trim(vArray[0]);
                            itemVal = trim(vArray[1]);
                            switch (hash_(itemName)) {
                                case "password"_hash:
                                    password = itemVal;
                                    break;
                                case "tag"_hash:
                                    remarks = itemVal;
                                    break;
                                case "over-tls"_hash:
                                    tls = itemVal;
                                    break;
                                case "tls-host"_hash:
                                    host = itemVal;
                                    sni = itemVal;
                                    break;
                                case "udp-relay"_hash:
                                    udp = itemVal;
                                    break;
                                case "fast-open"_hash:
                                    tfo = itemVal;
                                    break;
                                case "tls-verification"_hash:
                                    scv = itemVal == "false";
                                    break;
                                case "tls13"_hash:
                                    tls13 = itemVal;
                                    break;
                                case "fp"_hash:
                                    fp = itemVal;
                                    break;
                                default:
                                    continue;
                            }
                        }
                        if (remarks.empty())
                            remarks = server + ":" + port;

                        trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, "", host, "", fp,
                                        sni, std::vector<std::string>{},
                                        tls == "true", udp, tfo, scv, tls13);
                        break;
                    case "http"_hash: //quantumult x style http links
                        server = trim(configs[0].substr(0, configs[0].rfind(':')));
                        port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                        if (port == "0")
                            continue;

                        for (i = 1; i < configs.size(); i++) {
                            vArray = split_first(trim(configs[i]), "=");
                            if (vArray.size() != 2)
                                continue;
                            itemName = trim(vArray[0]);
                            itemVal = trim(vArray[1]);
                            switch (hash_(itemName)) {
                                case "username"_hash:
                                    username = itemVal;
                                    break;
                                case "password"_hash:
                                    password = itemVal;
                                    break;
                                case "tag"_hash:
                                    remarks = itemVal;
                                    break;
                                case "over-tls"_hash:
                                    tls = itemVal;
                                    break;
                                case "tls-verification"_hash:
                                    scv = itemVal == "false";
                                    break;
                                case "tls13"_hash:
                                    tls13 = itemVal;
                                    break;
                                case "fast-open"_hash:
                                    tfo = itemVal;
                                    break;
                                default:
                                    continue;
                            }
                        }
                        if (remarks.empty())
                            remarks = server + ":" + port;

                        if (username == "none")
                            username.clear();
                        if (password == "none")
                            password.clear();

                        httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password,
                                      tls == "true", tfo, scv, tls13);
                        break;
                    default:
                        continue;
                }
                break;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
    return index;
}

void explodeSSTap(std::string sstap, std::vector<Proxy> &nodes) {
    std::string configType, group, remarks, server, port;
    std::string cipher;
    std::string user, pass;
    std::string protocol, protoparam, obfs, obfsparam;
    Document json;
    uint32_t index = nodes.size();
    json.Parse(sstap.data());
    if (json.HasParseError() || !json.IsObject())
        return;

    for (uint32_t i = 0; i < json["configs"].Size(); i++) {
        Proxy node;
        json["configs"][i]["group"] >> group;
        json["configs"][i]["remarks"] >> remarks;
        json["configs"][i]["server"] >> server;
        port = GetMember(json["configs"][i], "server_port");
        if (port == "0")
            continue;

        if (remarks.empty())
            remarks = server + ":" + port;

        json["configs"][i]["password"] >> pass;
        json["configs"][i]["type"] >> configType;
        switch (to_int(configType, 0)) {
            case 5: //socks 5
                json["configs"][i]["username"] >> user;
                socksConstruct(node, group, remarks, server, port, user, pass);
                break;
            case 6: //ss/ssr
                json["configs"][i]["protocol"] >> protocol;
                json["configs"][i]["obfs"] >> obfs;
                json["configs"][i]["method"] >> cipher;
                if (find(ss_ciphers.begin(), ss_ciphers.end(), cipher) != ss_ciphers.end() && protocol == "origin" &&
                    obfs == "plain") //is ss
                {
                    ssConstruct(node, group, remarks, server, port, pass, cipher, "", "");
                } else //is ssr cipher
                {
                    json["configs"][i]["obfsparam"] >> obfsparam;
                    json["configs"][i]["protocolparam"] >> protoparam;
                    ssrConstruct(node, group, remarks, server, port, protocol, cipher, obfs, pass, obfsparam,
                                 protoparam);
                }
                break;
            default:
                continue;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeNetchConf(std::string netch, std::vector<Proxy> &nodes) {
    Document json;
    uint32_t index = nodes.size();

    json.Parse(netch.data());
    if (json.HasParseError() || !json.IsObject())
        return;

    if (!json.HasMember("Server"))
        return;

    for (uint32_t i = 0; i < json["Server"].Size(); i++) {
        Proxy node;
        explodeNetch("Netch://" + base64Encode(json["Server"][i] | SerializeObject()), node);

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

int explodeConfContent(const std::string &content, std::vector<Proxy> &nodes) {
    ConfType filetype = ConfType::Unknow;

    if (strFind(content, "\"version\""))
        filetype = ConfType::SS;
    else if (strFind(content, "\"serverSubscribes\""))
        filetype = ConfType::SSR;
    else if (strFind(content, "\"uiItem\"") || strFind(content, "vnext"))
        filetype = ConfType::V2Ray;
    else if (strFind(content, "\"proxy_apps\""))
        filetype = ConfType::SSConf;
    else if (strFind(content, "\"idInUse\""))
        filetype = ConfType::SSTap;
    else if (strFind(content, "\"local_address\"") && strFind(content, "\"local_port\""))
        filetype = ConfType::SSR; //use ssr config parser
    else if (strFind(content, "\"ModeFileNameType\""))
        filetype = ConfType::Netch;

    switch (filetype) {
        case ConfType::SS:
            explodeSSConf(content, nodes);
            break;
        case ConfType::SSR:
            explodeSSRConf(content, nodes);
            break;
        case ConfType::V2Ray:
            explodeVmessConf(content, nodes);
            break;
        case ConfType::SSConf:
            explodeSSAndroid(content, nodes);
            break;
        case ConfType::SSTap:
            explodeSSTap(content, nodes);
            break;
        case ConfType::Netch:
            explodeNetchConf(content, nodes);
            break;
        default:
            //try to parse as a local subscription
            explodeSub(content, nodes);
    }

    return !nodes.empty();
}

void explodeSingboxTransport(rapidjson::Value &singboxNode, std::string &net, std::string &host, std::string &path,
                             std::string edge) {
    if (singboxNode.HasMember("transport") && singboxNode["transport"].IsObject()) {
        rapidjson::Value transport = singboxNode["transport"].GetObject();
        net = GetMember(transport, "type");
        switch (hash_(net)) {
            case "http"_hash: {
                host = GetMember(transport, "host");
                break;
            }
            case "ws"_hash: {
                path = GetMember(transport, "path");
                if (transport.HasMember("headers") && transport["headers"].IsObject()) {
                    rapidjson::Value headers = transport["headers"].GetObject();
                    host = GetMember(headers, "Host");
                    edge = GetMember(headers, "Edge");
                }
                break;
            }
            case "grpc"_hash: {
                path = GetMember(transport, "service_name");
                break;
            }
            default:
                net = "tcp";
                path.clear();
                break;
        }
    } else {
        net = "tcp";
        host.clear();
        edge.clear();
        path.clear();
    }
}

void explodeSingbox(rapidjson::Value &outbounds, std::vector<Proxy> &nodes) {
    uint32_t index = nodes.size();
    for (rapidjson::SizeType i = 0; i < outbounds.Size(); ++i) {
        if (outbounds[i].IsObject()) {
            std::string proxytype, ps, server, port, cipher, group, password, ports, tempPassword; //common
            std::string type = "none", id, aid = "0", net = "tcp", path, host, edge, tls, sni; //vmess
            std::string fp = "chrome", pbk, sid, packet_encoding, encryption; //vless
            std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, pluginopts_mux; //ss
            std::string protocol, protoparam, obfs, obfsparam; //ssr
            std::string flow, mode, xhttp_mode, xhttp_extra, xhttp_download_settings; //trojan/xhttp
            std::string user; //socks
            std::string ip, ipv6, private_key, public_key, mtu; //wireguard
            std::string auth, up, down, obfsParam, insecure, alpn; //hysteria
            std::string obfsPassword; //hysteria2
            string_array dns_server;
            std::string fingerprint;
            std::string congestion_control, udp_relay_mode; //quic
            std::string underlying_proxy;
            tribool udp, tfo, scv, rrt, disableSni;
            rapidjson::Value singboxNode = outbounds[i].GetObject();
            if (singboxNode.HasMember("type") && singboxNode["type"].IsString()) {
                Proxy node;
                proxytype = singboxNode["type"].GetString();
                proxytype = toLower(proxytype);
                ps = GetMember(singboxNode, "tag");
                server = GetMember(singboxNode, "server");
                port = GetMember(singboxNode, "server_port");
                underlying_proxy = GetMember(singboxNode, "detour");
                tfo = GetMember(singboxNode, "tcp_fast_open");
                node.InterfaceName = GetMember(singboxNode, "bind_interface");
                if (singboxNode.HasMember("routing_mark") && singboxNode["routing_mark"].IsInt())
                    node.RoutingMark = singboxNode["routing_mark"].GetInt();
                if (singboxNode.HasMember("tcp_multi_path") && singboxNode["tcp_multi_path"].IsBool())
                    node.MPTCP = singboxNode["tcp_multi_path"].GetBool();
                std::vector<std::string> alpnList;
                if (singboxNode.HasMember("tls") && singboxNode["tls"].IsObject()) {
                    rapidjson::Value tlsObj = singboxNode["tls"].GetObject();
                    if (tlsObj.HasMember("enabled") && tlsObj["enabled"].IsBool() && tlsObj["enabled"].GetBool()) {
                        tls = "tls";
                    }
                    sni = GetMember(tlsObj, "server_name");
                    if (tlsObj.HasMember("alpn") && tlsObj["alpn"].IsArray() && !tlsObj["alpn"].Empty()) {
                        rapidjson::Value alpns = tlsObj["alpn"].GetArray();
                        if (alpns.Size() > 0) {
                            alpn = alpns[0].GetString();
                            for (auto &item: tlsObj["alpn"].GetArray()) {
                                if (item.IsString())
                                    alpnList.emplace_back(item.GetString());
                            }
                        }
                    }
                    if (tlsObj.HasMember("insecure") && tlsObj["insecure"].IsBool()) {
                        scv = tlsObj["insecure"].GetBool();
                    }
                    if (tlsObj.HasMember("disable_sni") && tlsObj["disable_sni"].IsBool()) {
                        disableSni = tlsObj["disable_sni"].GetBool();
                    }
                    if (tlsObj.HasMember("certificate") && tlsObj["certificate"].IsString()) {
                        public_key = tlsObj["certificate"].GetString();
                    }
                    if (tlsObj.HasMember("reality") && tlsObj["reality"].IsObject()) {
                        tls = "reality";
                        rapidjson::Value reality = tlsObj["reality"].GetObject();
                        if (reality.HasMember("server_name") && reality["server_name"].IsString()) {
                            host = reality["server_name"].GetString();
                        }
                        if (reality.HasMember("public_key") && reality["public_key"].IsString()) {
                            pbk = reality["public_key"].GetString();
                        }
                        if (reality.HasMember("short_id") && reality["short_id"].IsString()) {
                            sid = reality["short_id"].GetString();
                        }
                    }
                    if (tlsObj.HasMember("utls") && tlsObj["utls"].IsObject()) {
                        if (rapidjson::Value reality = tlsObj["utls"].GetObject();
                            reality.HasMember("fingerprint") && reality["fingerprint"].IsString()) {
                            fingerprint = reality["fingerprint"].GetString();
                            // vless / trojan 分支取的是 fp（默认 "chrome"），不是 fingerprint。
                            // 只赋值 fingerprint 会让配置里的指纹被静默丢弃，仅 anytls 能读到。
                            fp = fingerprint;
                        }
                    }
                } else {
                    tls = "false";
                }
                switch (hash_(proxytype)) {
                    case "vmess"_hash:
                        group = V2RAY_DEFAULT_GROUP;
                        id = GetMember(singboxNode, "uuid");
                        if (id.length() < 36) {
                            break;
                        }
                        aid = GetMember(singboxNode, "alter_id");
                        cipher = GetMember(singboxNode, "security");
                        explodeSingboxTransport(singboxNode, net, host, path, edge);
                        vmessConstruct(node, group, ps, server, port, "", id, aid, net, cipher, path, host, edge, tls,
                                       sni, alpnList, udp,
                                       tfo, scv, tribool(), underlying_proxy);
                        if (singboxNode.HasMember("global_padding") && singboxNode["global_padding"].IsBool())
                            node.GlobalPadding = singboxNode["global_padding"].GetBool();
                        if (singboxNode.HasMember("authenticated_length") &&
                            singboxNode["authenticated_length"].IsBool())
                            node.AuthenticatedLength = singboxNode["authenticated_length"].GetBool();
                        break;
                    case "shadowsocks"_hash:
                        group = SS_DEFAULT_GROUP;
                        cipher = GetMember(singboxNode, "method");
                        password = GetMember(singboxNode, "password");
                        plugin = GetMember(singboxNode, "plugin");
                        pluginopts = GetMember(singboxNode, "plugin_opts");
                        ssConstruct(node, group, ps, server, port, password, cipher, plugin, pluginopts, udp, tfo,
                                    scv, tribool(), underlying_proxy);
                        break;
                    case "trojan"_hash:
                        group = TROJAN_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        explodeSingboxTransport(singboxNode, net, host, path, edge);
                        trojanConstruct(node, group, ps, server, port, password, net, host, path, fp, sni, alpnList,
                                        true, udp,
                                        tfo,
                                        scv, tribool(), underlying_proxy);
                        break;
                    case "vless"_hash:
                        group = XRAY_DEFAULT_GROUP;
                        id = GetMember(singboxNode, "uuid");
                        flow = GetMember(singboxNode, "flow");
                        encryption = GetMember(singboxNode, "encryption");
                        packet_encoding = GetMember(singboxNode, "packet_encoding");
                        if (singboxNode.HasMember("transport") && singboxNode["transport"].IsObject()) {
                            rapidjson::Value transport = singboxNode["transport"].GetObject();
                            net = GetMember(transport, "type");
                            switch (hash_(net)) {
                                case "tcp"_hash: {
                                    break;
                                }
                                case "ws"_hash: {
                                    path = GetMember(transport, "path");
                                    if (transport.HasMember("headers") && transport["headers"].IsObject()) {
                                        rapidjson::Value headers = transport["headers"].GetObject();
                                        host = GetMember(headers, "Host");
                                        edge = GetMember(headers, "Edge");
                                    }
                                    break;
                                }
                                case "http"_hash: {
                                    host = GetMember(transport, "host");
                                    path = GetMember(transport, "path");
                                    edge.clear();
                                    break;
                                }
                                case "httpupgrade"_hash: {
                                    net = "h2";
                                    host = GetMember(transport, "host");
                                    path = GetMember(transport, "path");
                                    edge.clear();
                                    break;
                                }
                                case "xhttp"_hash: {
                                    host = GetMember(transport, "host");
                                    path = GetMember(transport, "path");
                                    edge.clear();
                                    xhttp_mode = GetMember(transport, "mode");
                                    xhttp_extra = getJsonMemberPreserve(transport, "extra");
                                    xhttp_download_settings = getJsonMemberPreserve(transport, "downloadSettings");
                                    if (xhttp_download_settings.empty())
                                        xhttp_download_settings = getJsonMemberPreserve(transport, "download_settings");
                                    break;
                                }
                                case "grpc"_hash: {
                                    host = server;
                                    path = GetMember(transport, "service_name");
                                    break;
                                }
                            }
                        }

                        vlessConstruct(node, group, ps, server, port, type, id, aid, net, "auto", flow, mode, path,
                                       host, "", tls, pbk, sid, fp, sni, alpnList, packet_encoding, udp, tribool(),
                                       tribool(), tribool(), underlying_proxy, tribool(), encryption);
                        if (net == "xhttp")
                            if (!assignXhttpFields(node, xhttp_mode, xhttp_extra,
                                                   xhttp_download_settings)) {
                                writeLog(0, "Skipping sing-box node: invalid downloadSettings",
                                         LOG_LEVEL_WARNING);
                                continue;
                            }
                        break;
                    case "http"_hash:
                        password = GetMember(singboxNode, "password");
                        user = GetMember(singboxNode, "username");
                        httpConstruct(node, group, ps, server, port, user, password, tls == "tls", tfo, scv,
                                      tribool(), underlying_proxy);
                        break;
                    case "wireguard"_hash:
                        group = WG_DEFAULT_GROUP;
                        ip = GetMember(singboxNode, "inet4_bind_address");
                        ipv6 = GetMember(singboxNode, "inet6_bind_address");
                        public_key = GetMember(singboxNode, "private_key");
                        private_key = GetMember(singboxNode, "public_key");
                        mtu = GetMember(singboxNode, "mtu");
                        password = GetMember(singboxNode, "pre_shared_key");
                        dns_server = {"8.8.8.8"};
                        wireguardConstruct(node, group, ps, server, port, ip, ipv6, private_key, public_key, password,
                                           dns_server, mtu, "0", "", "", udp, underlying_proxy);
                        break;
                    case "socks"_hash:
                        group = SOCKS_DEFAULT_GROUP;
                        user = GetMember(singboxNode, "username");
                        password = GetMember(singboxNode, "password");
                        socksConstruct(node, group, ps, server, port, user, password, tribool(), tribool(),
                                       tribool(), underlying_proxy);
                        break;
                    case "hysteria"_hash:
                        group = HYSTERIA_DEFAULT_GROUP;
                        up = GetMember(singboxNode, "up");
                        if (up.empty()) {
                            up = GetMember(singboxNode, "up_mbps");
                        }
                        down = GetMember(singboxNode, "down");
                        if (down.empty()) {
                            down = GetMember(singboxNode, "down_mbps");
                        }
                        auth = GetMember(singboxNode, "auth_str");
                        type = GetMember(singboxNode, "network");
                        obfsParam = GetMember(singboxNode, "obfs");
                        hysteriaConstruct(node, group, ps, server, port, type, auth, "", host, up, down, alpn,
                                          obfsParam, insecure, ports, sni,
                                          udp, tfo, scv, tribool(), underlying_proxy);
                        break;
                    case "anytls"_hash:
                        group = ANYTLS_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, ps, port, password, server, alpnList, fingerprint,
                                        sni,
                                        udp,
                                        tribool(), scv, tribool(), underlying_proxy, 30, 30, 0);
                        break;
                    case "hysteria2"_hash:
                        group = HYSTERIA2_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        up = GetMember(singboxNode, "up");
                        down = GetMember(singboxNode, "down");
                        if (singboxNode.HasMember("obfs") && singboxNode["obfs"].IsObject()) {
                            rapidjson::Value obfsOpt = singboxNode["obfs"].GetObject();
                            obfsParam = GetMember(obfsOpt, "type");
                            obfsPassword = GetMember(obfsOpt, "password");
                        }
                        hysteria2Construct(node, group, ps, server, port, password, host, up, down, alpn, obfsParam,
                                           obfsPassword, sni, public_key, "", udp, tfo, scv, underlying_proxy);
                        break;
                    case "tuic"_hash:
                        group = TUIC_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        id = GetMember(singboxNode, "uuid");
                        congestion_control = GetMember(singboxNode, "congestion_control");
                        if (singboxNode.HasMember("zero_rtt_handshake") && singboxNode["zero_rtt_handshake"].IsBool()) {
                            rrt = singboxNode["zero_rtt_handshake"].GetBool();
                        }
                        udp_relay_mode = GetMember(singboxNode, "udp_relay_mode");
                        tuicConstruct(node, TUIC_DEFAULT_GROUP, ps, server, port, password, congestion_control, alpn,
                                      sni, id, udp_relay_mode, "",
                                      tribool(),
                                      tribool(), scv, rrt, disableSni, 15000, underlying_proxy);
                        break;
                    default:
                        continue;
                }
                node.Id = index;
                nodes.emplace_back(std::move(node));
                index++;
            }
        }
    }
}

void explodeTuic(const std::string &tuic, Proxy &node) {
    std::string add, port, password, host, insecure, alpn, remarks, sni, ports, congestion_control;
    std::string addition;
    tribool scv;
    std::string link = tuic.substr(7);
    string_size pos;

    extractRemark(link, remarks);

    pos = link.rfind("?");
    if (pos != std::string::npos) {
        addition = link.substr(pos + 1);
        link.erase(pos);
    }

    // 先按最后一个 @ 分出 userinfo 再整体解码：v2rayN 会把 uuid:password 整段编码成 uuid%3Apassword，
    // 先按 ':' 切分会落到 host:port 上，产生空 server 让 mihomo 拒绝整份配置
    std::string uuid;
    pos = link.rfind("@");
    if (pos != std::string::npos) {
        std::string userinfo = decodeUserinfo(link.substr(0, pos));
        link.erase(0, pos + 1);
        // uuid 不含 ':'，按第一个 ':' 切分，密码里的 ':' 得以保留
        string_size colon = userinfo.find(':');
        uuid = userinfo.substr(0, colon);
        if (colon != std::string::npos)
            password = userinfo.substr(colon + 1);
    }

    if (!link.empty() && link.back() == '/')
        link.pop_back();
    pos = link.rfind(":");
    if (pos != std::string::npos && link.find(']', pos) == std::string::npos) {
        add = link.substr(0, pos);
        port = link.substr(pos + 1);
    }

    if (add.length() > 2 && add.front() == '[' && add.back() == ']')
        add = add.substr(1, add.length() - 2);
    // mihomo 要求 server 与合法端口，缺失会让整份配置加载失败
    if (add.empty() || to_int(port, 0) <= 0)
        return;

    scv = getUrlArg(addition, "insecure");
    // v2rayN / NekoBox 用 allow_insecure
    if (scv.is_undef())
        scv = getUrlArg(addition, "allow_insecure");
    alpn = getUrlAlpn(addition);
    sni = getUrlArg(addition, "sni");
    congestion_control = getUrlArg(addition, "congestion_control");
    std::string udp_relay_mode = getUrlArg(addition, "udp_relay_mode");
    if (remarks.empty())
        remarks = add + ":" + port;
    tuicConstruct(node, TUIC_DEFAULT_GROUP, remarks, add, port, password, congestion_control, alpn, sni, uuid,
                  udp_relay_mode.empty() ? "native" : udp_relay_mode,
                  "",
                  tribool(),
                  tribool(), scv);

    return;
}

void explodeAnyTLS(std::string anytls, Proxy &node) {
    std::string add, port, password, remarks, addition, sni, fp;
    std::vector<std::string> alpnList;
    tribool udp, tfo, scv;
    anytls = anytls.substr(9);
    string_size pos;

    extractRemark(anytls, remarks);

    pos = anytls.rfind("?");
    if (pos != anytls.npos) {
        addition = anytls.substr(pos + 1);
        anytls.erase(pos);
    }

    pos = anytls.rfind("@");
    if (pos != anytls.npos) {
        password = decodeUserinfo(anytls.substr(0, pos));
        anytls = anytls.substr(pos + 1);
    }

    // 规范写法 host:port/?...，端口可省略（默认 443）
    if (!anytls.empty() && anytls.back() == '/')
        anytls.pop_back();
    pos = anytls.rfind(":");
    if (pos != anytls.npos && anytls.find(']', pos) == anytls.npos) {
        add = anytls.substr(0, pos);
        port = anytls.substr(pos + 1);
    } else {
        add = anytls;
        port = "443";
    }

    if (add.length() > 2 && add.front() == '[' && add.back() == ']')
        add = add.substr(1, add.length() - 2);

    if (remarks.empty())
        remarks = add + ":" + port;

    alpnList = getUrlAlpnList(addition);

    fp = getUrlArg(addition, "fp");
    if (fp.empty())
        fp = getUrlArg(addition, "fingerprint");
    // hpkp 是 HTTP Public Key Pinning，属服务器证书指纹，与 fp= 的浏览器指纹不同
    const std::string anytls_hpkp = urlDecode(getUrlArg(addition, "hpkp"));
    sni = getUrlArg(addition, "sni");
    if (sni.empty())
        sni = getUrlArg(addition, "peer");
    udp = getUrlArg(addition, "udp");
    tfo = getUrlArg(addition, "tfo");
    scv = getUrlArg(addition, "insecure");

    anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, port, password, add, alpnList, fp, sni, udp, tfo, scv,
                    tribool(), "", 30, 30, 0);
    node.CertFingerprint = anytls_hpkp;
}

void explode(const std::string &link, Proxy &node) {
    if (startsWith(link, "ssr://"))
        explodeSSR(link, node);
    else if (startsWith(link, "vmess://") || startsWith(link, "vmess1://"))
        explodeVmess(link, node);
    else if (startsWith(link, "ss://"))
        explodeSS(link, node);
    else if (startsWith(link, "socks://") || startsWith(link, "https://t.me/socks") || startsWith(link, "tg://socks"))
        explodeSocks(link, node);
    else if (startsWith(link, "https://t.me/http") || startsWith(link, "tg://http")) //telegram style http link
        explodeHTTP(link, node);
    else if (startsWith(link, "Netch://"))
        explodeNetch(link, node);
    else if (startsWith(link, "trojan://") || startsWith(link, "trojan-go://"))
        explodeTrojan(link, node);
    else if (strFind(link, "vless://") || strFind(link, "vless1://"))
        explodeVless(link, node);
    else if (strFind(link, "hysteria://") || strFind(link, "hy://"))
        explodeHysteria(link, node);
    else if (strFind(link, "tuic://"))
        explodeTuic(link, node);
    else if (strFind(link, "anytls://"))
        explodeAnyTLS(link, node);
    else if (strFind(link, "hysteria2://") || strFind(link, "hy2://"))
        explodeHysteria2(link, node);
    else if (strFind(link, "mierus://") || strFind(link, "mieru://"))
        explodeMierus(link, node);
    else if (isLink(link))
        explodeHTTPSub(link, node);
}

void explodeSub(std::string sub, std::vector<Proxy> &nodes) {
    std::stringstream strstream;
    std::string strLink;
    bool processed = false;

    //try to parse as SSD configuration
    if (startsWith(sub, "ssd://")) {
        explodeSSD(sub, nodes);
        processed = true;
    }

    //try to parse as clash configuration
    try {
        if (!processed && regFind(sub, "\"?(Proxy|proxies)\"?:")) {
            regGetMatch(sub, R"(^(?:Proxy|proxies):$\s(?:(?:^ +?.*$| *?-.*$|)\s?)+)", 1, &sub);
            Node yamlnode = Load(sub);
            if (yamlnode.size() && (yamlnode["Proxy"].IsDefined() || yamlnode["proxies"].IsDefined())) {
                explodeClash(yamlnode, nodes);
                processed = true;
            }
        }
    } catch (std::exception &e) {
        //writeLog(0, e.what(), LOG_LEVEL_DEBUG);
        //ignore
        throw;
    }
    try {
        std::string pattern = "\"?(inbounds)\"?:";
        if (!processed &&
            regFind(sub, pattern)) {
            pattern = "\"?(outbounds)\"?:";
            if (regFind(sub, pattern)) {
                pattern = "\"?(route)\"?:";
                if (regFind(sub, pattern)) {
                    rapidjson::Document document;
                    document.Parse(sub.c_str());
                    if (!document.HasParseError() || document.IsObject()) {
                        rapidjson::Value &value = document["outbounds"];
                        if (value.IsArray() && !value.Empty()) {
                            explodeSingbox(value, nodes);
                            processed = true;
                        }
                    }
                }
            }
        }
    } catch (std::exception &e) {
        writeLog(LOG_TYPE_ERROR, e.what(), LOG_LEVEL_ERROR);
        //writeLog(0, e.what(), LOG_LEVEL_DEBUG);
        //ignore
        throw;
    }
    //try to parse as surge configuration
    if (!processed && explodeSurge(sub, nodes)) {
        processed = true;
    }

    //try to parse as normal subscription
    if (!processed) {
        // Direct protocol links must not be base64-decoded — doing so corrupts them because
        // letters/digits in the URL are valid base64 chars, and '=' in query params terminates
        // the decoder loop early.  Skip decoding when the input already looks like a link.
        static const char *const directSchemes[] = {
            "vless://", "vmess://", "ss://", "ssr://", "trojan://", "trojan-go://",
            "hysteria://", "hy://", "hysteria2://", "hy2://", "tuic://", "anytls://",
            "mieru://", "mierus://",
            "wg://", "wireguard://", "socks://", "socks5://", nullptr
        };
        bool isDirectLink = false;
        const std::string trimmedSub = trim(sub);
        for (int si = 0; directSchemes[si]; ++si) {
            if (startsWith(trimmedSub, directSchemes[si])) { isDirectLink = true; break; }
        }
        if (!isDirectLink)
            sub = urlSafeBase64Decode(sub);
        if (regFind(sub, "(vmess|shadowsocks|http|trojan)\\s*?=")) {
            if (explodeSurge(sub, nodes))
                return;
        }
        strstream << sub;
        char delimiter =
                count(sub.begin(), sub.end(), '\n') < 1 ? count(sub.begin(), sub.end(), '\r') < 1 ? ' ' : '\r' : '\n';
        while (getline(strstream, strLink, delimiter)) {
            Proxy node;
            if (strLink.rfind('\r') != std::string::npos)
                strLink.erase(strLink.size() - 1);
            explode(strLink, node);
            if (strLink.empty() || node.Type == ProxyType::Unknown) {
                continue;
            }
            nodes.emplace_back(std::move(node));
        }
    }
}
