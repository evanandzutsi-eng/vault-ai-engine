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
///   5. (Optional) ML-powered contextual classifier — ONNX Runtime.
///
/// All regular expressions are compiled once during construction. The object
/// is stateless afterwards and safe to share across request threads.
class VaultFirewall {
public:
    VaultFirewall();

    /// Scan `text` and return the firewall decision.
    /// If `use_ml` is true (default) and the ONNX model is available (see
    /// `MLClassifier::available()`), the prompt is additionally passed to the
    /// ML model after the regex layers; the result is reflected in
    /// `result.reason` and `result.category`.
    FirewallResult scan(const std::string& text, bool use_ml = true) const;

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

/// ONNX-based ML classifier for contextual prompt-injection detection.
///
/// Loads a small DistilBERT-style ONNX model and returns a confidence score
/// in [0,1] (higher = more likely injection). If the model file cannot be
/// loaded, `available()` returns false and all `scan()` calls fall back to
/// the deterministic regex-only behaviour.
class MLClassifier {
public:
    MLClassifier();

    /// Returns true if the ONNX model was loaded successfully.
    bool available() const noexcept;

    /// Run the ONNX model on `prompt`. Returns confidence in [0,1].
    /// If the model is not available, returns 0.0 and does not throw.
    double infer(const std::string& prompt) const;

    /// Model path used at construction (for diagnostics).
    std::string model_path() const noexcept;

private:
    bool available_{false};
    std::string model_path_{};
};

}  // namespace vault_ai_engine