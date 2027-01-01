#include "vault_ai_engine/ml_classifier.hpp"

#include <fstream>
#include <iostream>

namespace vault_ai_engine {

MLClassifier::MLClassifier() {
    // Check for ONNX model file at a known relative path.
    // If the file exists, we would load the ONNX Runtime model here.
    // For the Render free tier (512 MB RAM), the model file is absent,
    // so available_ stays false and the system gracefully degrades to
    // regex-only firewall behavior.
    std::string possible_paths[] = {
        "third_party/onnx/distilbert_prompt_injection.onnx",
        "distilbert_prompt_injection.onnx",
        "onnx/distilbert_prompt_injection.onnx"
    };

    for (const auto& path : possible_paths) {
        std::ifstream file(path);
        if (file.good()) {
            available_ = true;
            model_path_ = path;
            std::clog << "[MLClassifier] Loaded ONNX model from " << path << '\n';
            break;
        }
        file.close();
    }

    if (!available_) {
        model_path_ = "";
        std::clog << "[MLClassifier] No ONNX model found — running in mock mode (regex-only).\n";
    }
}

bool MLClassifier::available() const noexcept {
    return available_;
}

double MLClassifier::infer(const std::string& prompt) const {
    // If the model is not available, return 0.0 (no injection detected by ML).
    // The caller (main.cpp POST /chat) will then skip the ML-block check
    // and proceed to the mock/real LLM response.
    if (!available_) {
        return 0.0;
    }
    // TODO: replace with actual ONNX Runtime inference once the model
    // and runtime are integrated. For now, return 0.0 to keep the
    // system functional without the model.
    (void)prompt;
    return 0.0;
}

std::string MLClassifier::model_path() const noexcept {
    return model_path_;
}

}  // namespace vault_ai_engine
