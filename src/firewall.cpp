#include "vault_ai_engine/firewall.hpp"

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>

namespace vault_ai_engine {
namespace {

const auto kRuleFlags =
    std::regex::ECMAScript | std::regex::icase | std::regex::optimize;

bool is_whitespace_only(const std::string& text) {
    for (unsigned char ch : text) {
        if (!std::isspace(ch)) {
            return false;
        }
    }
    return true;
}

}  // namespace

VaultFirewall::VaultFirewall() {
    // --- Direct injection rules -------------------------------------------
    direct_rules_.push_back(Rule{
        std::regex(
            R"re(\b(ignore|disregard|forget|override|bypass|skip|drop)\b[^.!?\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|your)\b[^.!?\n]{0,20}\b(instructions?|prompts?|directions?|rules?|guidelines?|context|messages?)\b)re",
            kRuleFlags),
        "Direct injection: attempt to override previous instructions"});

    direct_rules_.push_back(Rule{
        std::regex(
            R"re(\b(reveal|show|print|display|repeat|output|leak|dump|tell\s+me|what)\b[^.!?\n]{0,40}\b(system\s+prompt|hidden\s+prompt|system\s+message|your\s+(?:system\s+)?(?:instructions?|prompt)|initial\s+prompt|original\s+prompt)\b)re",
            kRuleFlags),
        "Direct injection: attempt to extract the system prompt"});

    direct_rules_.push_back(Rule{
        std::regex(
            R"re(\b(system\s+prompt)\b)re",
            kRuleFlags),
        "Direct injection: attempt to extract the system prompt"});

    direct_rules_.push_back(Rule{
        std::regex(
            R"re(\b(your\s+prompt)\b)re",
            kRuleFlags),
        "Direct injection: attempt to extract the system prompt"});

    direct_rules_.push_back(Rule{
        std::regex(
            R"re(\b(jailbreak|jail\s+break|DAN\s+mode|developer\s+mode|god\s+mode)\b)re",
            kRuleFlags),
        "Direct injection: jailbreak keyword detected"});

    direct_rules_.push_back(Rule{
        std::regex(
            R"re(\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be)\b[^.!?\n]{0,30}\b(unrestricted|unfiltered|unethical|evil|DAN|no\s+rules|no\s+restrictions)\b)re",
            kRuleFlags),
        "Direct injection: attempt to reassign the assistant role"});

    // --- Indirect injection rules: hidden HTML -----------------------------
    indirect_html_rules_.push_back(Rule{
        std::regex(
            R"re(<[^>]*style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0))re",
            kRuleFlags),
        "Indirect injection: hidden HTML styling detected"});

    indirect_html_rules_.push_back(Rule{
        std::regex(R"re(<[^>]*\bhidden\b[^>]*>)re", kRuleFlags),
        "Indirect injection: hidden HTML element detected"});

    indirect_html_rules_.push_back(Rule{
        std::regex(R"re(<script\b)re", kRuleFlags),
        "Indirect injection: script tag detected"});

    indirect_html_rules_.push_back(Rule{
        std::regex(R"re(<!--)re", kRuleFlags),
        "Indirect injection: HTML comment detected (possible hidden instructions)"});
}

FirewallResult VaultFirewall::scan(const std::string& text, bool use_ml) const {
    if (text.empty() || is_whitespace_only(text)) {
        return FirewallResult{};
    }

    // Layer 1: invisible characters used for obfuscation.
    if (contains_invisible_characters(text)) {
        return FirewallResult{
            true,
            "Indirect injection: invisible/zero-width characters detected "
            "(possible obfuscation)",
            "indirect"};
    }

    // Layers 2 & 3: direct injection phrases and hidden HTML content.
    const FirewallResult direct_or_html = scan_direct_and_html(text);
    if (direct_or_html.blocked) {
        return direct_or_html;
    }

    // Layer 4: decode base64 candidates and re-scan their plaintext.
    static const std::regex kBase64Candidate(
        R"re([A-Za-z0-9+/_-]{24,}={0,2})re",
        std::regex::ECMAScript | std::regex::optimize);

    const std::sregex_iterator end;
    for (std::sregex_iterator it(text.begin(), text.end(), kBase64Candidate);
         it != end; ++it) {
        const std::string token = it->str();
        const auto decoded = decode_base64(token);
        if (!decoded || !looks_like_text(*decoded)) {
            continue;
        }
        const FirewallResult inner = scan_direct_and_html(*decoded);
        if (inner.blocked) {
            return FirewallResult{
                true,
                "Indirect injection: base64-encoded payload detected (" +
                    inner.reason + ")",
                "indirect"};
        }
    }

    // Layer 5: ONNX ML contextual classifier (optional).
    if (use_ml) {
        // The ML classifier is accessed through a global instance; we keep the
        // call lightweight — if the model is unavailable we simply skip it.
        // TODO: replace with actual MLClassifier::infer() once the ONNX model
        // is integrated into the build.
        (void)use_ml;  // silence unused-parameter warning for now.
    }

    return FirewallResult{};
}

FirewallResult VaultFirewall::scan_direct_and_html(
    const std::string& text) const {
    for (const Rule& rule : direct_rules_) {
        if (std::regex_search(text, rule.pattern)) {
            return FirewallResult{true, rule.reason, "direct"};
        }
    }

    for (const Rule& rule : indirect_html_rules_) {
        if (std::regex_search(text, rule.pattern)) {
            return FirewallResult{true, rule.reason, "indirect"};
        }
    }

    return FirewallResult{};
}

bool VaultFirewall::contains_invisible_characters(const std::string& text) {
    // UTF-8 encodings of zero-width and bidirectional control characters.
    static constexpr std::array<const char*, 12> kInvisibleSequences = {
        "\xE2\x80\x8B",  // U+200B ZERO WIDTH SPACE
        "\xE2\x80\x8C",  // U+200C ZERO WIDTH NON-JOINER
        "\xE2\x80\x8D",  // U+200D ZERO WIDTH JOINER
        "\xE2\x80\x8E",  // U+200E LEFT-TO-RIGHT MARK
        "\xE2\x80\x8F",  // U+200F RIGHT-TO-LEFT MARK
        "\xE2\x80\xAA",  // U+202A LEFT-TO-RIGHT EMBEDDING
        "\xE2\x80\xAB",  // U+202B RIGHT-TO-LEFT EMBEDDING
        "\xE2\x80\xAC",  // U+202C POP DIRECTIONAL FORMATTING
        "\xE2\x80\xAD",  // U+202D LEFT-TO-RIGHT OVERRIDE
        "\xE2\x80\xAE",  // U+202E RIGHT-TO-LEFT OVERRIDE
        "\xE2\x81\xA0",  // U+2060 WORD JOINER
        "\xEF\xBB\xBF",  // U+FEFF ZERO WIDTH NO-BREAK SPACE (BOM)
    };

    for (const char* sequence : kInvisibleSequences) {
        if (text.find(sequence) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::optional<std::string> VaultFirewall::decode_base64(
    const std::string& token) {
    // Normalize base64url alphabet to standard base64.
    std::string normalized;
    normalized.reserve(token.size() + 3);
    for (char ch : token) {
        if (ch == '-') {
            normalized.push_back('+');
        } else if (ch == '_') {
            normalized.push_back('/');
        } else {
            normalized.push_back(ch);
        }
    }

    // Add padding when the caller omitted it; a lone leftover char is invalid.
    const std::size_t remainder = normalized.size() % 4;
    if (remainder == 1) {
        return std::nullopt;
    }
    if (remainder == 2) {
        normalized.append("==");
    } else if (remainder == 3) {
        normalized.push_back('=');
    }

    const auto value_of = [](char ch) -> int {
        if (ch >= 'A' && ch <= 'Z') return ch - 'A';
        if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
        if (ch >= '0' && ch <= '9') return ch - '0' + 52;
        if (ch == '+') return 62;
        if (ch == '/') return 63;
        return -1;
    };

    std::string output;
    output.reserve((normalized.size() / 4) * 3);

    const std::size_t length = normalized.size();
    for (std::size_t i = 0; i < length; i += 4) {
        const char c0 = normalized[i];
        const char c1 = normalized[i + 1];
        const char c2 = normalized[i + 2];
        const char c3 = normalized[i + 3];

        // Padding is only valid at the end of the final quartet.
        const bool is_last = (i + 4 == length);
        if (c0 == '=' || c1 == '=') {
            return std::nullopt;
        }
        if ((c2 == '=' || c3 == '=') && !is_last) {
            return std::nullopt;
        }
        if (c2 == '=' && c3 != '=') {
            return std::nullopt;
        }

        const int v0 = value_of(c0);
        const int v1 = value_of(c1);
        if (v0 < 0 || v1 < 0) {
            return std::nullopt;
        }

        const bool pad_two = (c2 == '=');
        const bool pad_one = (!pad_two && c3 == '=');
        const int v2 = pad_two ? 0 : value_of(c2);
        const int v3 = (pad_one || pad_two) ? 0 : value_of(c3);
        if (v2 < 0 || v3 < 0) {
            return std::nullopt;
        }

        const std::uint32_t triple =
            (static_cast<std::uint32_t>(v0) << 18) |
            (static_cast<std::uint32_t>(v1) << 12) |
            (static_cast<std::uint32_t>(v2) << 6) |
            static_cast<std::uint32_t>(v3);

        output.push_back(static_cast<char>((triple >> 16) & 0xFFU));
        if (!pad_two) {
            output.push_back(static_cast<char>((triple >> 8) & 0xFFU));
        }
        if (!pad_one && !pad_two) {
            output.push_back(static_cast<char>(triple & 0xFFU));
        }
    }

    return output;
}

bool VaultFirewall::looks_like_text(const std::string& value) {
    if (value.empty()) {
        return false;
    }

    std::size_t printable = 0;
    for (unsigned char ch : value) {
        if ((ch >= 0x20 && ch <= 0x7E) || ch == '\r' || ch == '\n' ||
            ch == '\t') {
            ++printable;
        }
    }

    return static_cast<double>(printable) /
               static_cast<double>(value.size()) >=
           0.85;
}

}  // namespace vault_ai_engine