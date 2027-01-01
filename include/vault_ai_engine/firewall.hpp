#pragma once

#include <optional>
#include <regex>
#include <string>
#include <vector>

namespace vault_ai_engine {

/// Result of scanning a single prompt.
struct FirewallResult {
    bool blocked = false;
    std::string reason;
    std::string category = "safe";
};

/// Deterministic prompt-injection firewall for Vault AI Engine.
///
/// Detection layers (evaluated in order):
///   1. Invisible / zero-width characters used to hide instructions.
///   2. Direct injection phrases ("ignore previous instructions", ...).
///   3. Hidden HTML content (display:none, hidden attributes, <script>,
///      comments).
///   4. Base64 / base64url blobs (>= 24 encoded chars) whose decoded payload
///      matches any of the rules above.
///
/// All regular expressions are compiled once during construction. The object
/// is stateless afterwards and safe to share across request threads.
class VaultFirewall {
public:
    VaultFirewall();

    /// Scan `text` and return the firewall decision.
    FirewallResult scan(const std::string& text) const;

private:
    struct Rule {
        std::regex pattern;
        std::string reason;
    };

    std::vector<Rule> direct_rules_;
    std::vector<Rule> indirect_html_rules_;

    FirewallResult scan_direct_and_html(const std::string& text) const;
    static bool contains_invisible_characters(const std::string& text);
    static std::optional<std::string> decode_base64(const std::string& token);
    static bool looks_like_text(const std::string& value);
};

}  // namespace vault_ai_engine
