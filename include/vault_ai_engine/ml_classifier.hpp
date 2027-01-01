#pragma once

#include <optional>
#include <string>
#include <vector>

namespace vault_ai_engine {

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
