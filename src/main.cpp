#include "httplib.h"
#include "json.hpp"
#include "vault_ai_engine/firewall.hpp"
#include "vault_ai_engine/metrics.hpp"

#include <cctype>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <iostream>
#include <mutex>
#include <string>

namespace {

using nlohmann::json;
using vault_ai_engine::FirewallResult;
using vault_ai_engine::Metrics;
using vault_ai_engine::VaultFirewall;
using vault_ai_engine::MLClassifier;

constexpr std::size_t kMaxPromptBytes = 32000;
constexpr std::size_t kMaxRequestBodyBytes = 1024 * 1024;  // 1 MiB
constexpr const char* kJsonContentType = "application/json; charset=utf-8";

std::mutex g_log_mutex;

void log_line(const char* level, const std::string& message) {
    const auto now = std::chrono::system_clock::now();
    const std::time_t time = std::chrono::system_clock::to_time_t(now);
    std::tm local_time{};
#ifdef _WIN32
    localtime_s(&local_time, &time);
#else
    localtime_r(&time, &local_time);
#endif

    std::ostringstream line;
    line << std::put_time(&local_time, "%Y-%m-%d %H:%M:%S") << " | " << level
         << " | vault_ai_engine | " << message << '\n';

    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::clog << line.str() << std::flush;
}

std::string dump_json(const json& payload) {
    return payload.dump(-1, ' ', false, json::error_handler_t::replace);
}

void send_json(httplib::Response& response, int status, const json& payload) {
    response.status = status;
    response.set_content(dump_json(payload), kJsonContentType);
}

bool is_whitespace_only(const std::string& text) {
    for (unsigned char ch : text) {
        if (!std::isspace(ch)) {
            return false;
        }
    }
    return true;
}

std::string trim_copy(const std::string& text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end &&
           std::isspace(static_cast<unsigned char>(text[begin]))) {
        ++begin;
    }
    while (end > begin &&
           std::isspace(static_cast<unsigned char>(text[end - 1]))) {
        --end;
    }
    return text.substr(begin, end - begin);
}

std::string preview_of(const std::string& prompt) {
    std::string preview;
    preview.reserve(120);
    bool previous_space = false;

    for (unsigned char ch : prompt) {
        if (std::isspace(ch)) {
            if (!preview.empty() && !previous_space) {
                preview.push_back(' ');
                previous_space = true;
            }
            continue;
        }
        if (preview.size() >= 120) {
            break;
        }
        preview.push_back(static_cast<char>(ch));
        previous_space = false;
    }

    while (!preview.empty() && preview.back() == ' ') {
        preview.pop_back();
    }
    return preview;
}

std::string mock_llm_response(const std::string& prompt) {
    return "[MOCK LLM] Prompt accepted by Vault firewall and forwarded: " +
           preview_of(prompt);
}

int env_int(const char* name, int fallback) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') {
        return fallback;
    }
    try {
        std::size_t consumed = 0;
        const int value = std::stoi(raw, &consumed);
        if (consumed == 0 || raw[consumed] != '\0') {
            return fallback;
        }
        return value;
    } catch (...) {
        return fallback;
    }
}

void reject_request(httplib::Response& response, int status,
                    const std::string& reason) {
    send_json(response, status,
              json{{"status", "error"}, {"reason", reason}});
}

}  // namespace

int main() {
    VaultFirewall firewall;
    Metrics metrics;
    MLClassifier ml;
    httplib::Server server;

    server.set_payload_max_length(kMaxRequestBodyBytes);
    server.set_read_timeout(10, 0);
    server.set_write_timeout(10, 0);

    // Serve the minimal web console (public/index.html) at the root.
    if (!server.set_mount_point("/", "./public")) {
        log_line("WARNING",
                 "Static UI directory './public' not found; GET / will "
                 "return 404");
    }

    server.set_exception_handler(
        [](const httplib::Request&, httplib::Response& response,
           std::exception_ptr) {
            reject_request(response, 500, "Internal server error");
        });

    server.set_logger([](const httplib::Request& request,
                         const httplib::Response& response) {
        log_line("INFO", request.method + " " + request.path + " -> " +
                             std::to_string(response.status));
    });

    server.Get("/health",
               [](const httplib::Request&, httplib::Response& response) {
                   send_json(response, 200, json{{"status", "ok"}});
               });

    server.Get("/metrics",
               [&metrics](const httplib::Request&, httplib::Response& response) {
                   response.set_content(metrics.render_prometheus(),
                                        Metrics::kContentType);
               });

    server.Get("/chat",
               [](const httplib::Request&, httplib::Response& response) {
                   reject_request(response, 405,
                                  "Method not allowed: use POST /chat with a "
                                  "JSON body {\"prompt\": \"...\"}");
               });

    server.Post("/chat",
                [&firewall, &metrics, &ml](const httplib::Request& request,
                                      httplib::Response& response) {
                    const json body =
                        json::parse(request.body, nullptr, false);
                    if (body.is_discarded() || !body.is_object()) {
                        reject_request(
                            response, 400,
                            "Request body must be a valid JSON object");
                        return;
                    }
                    if (body.size() != 1 || !body.contains("prompt")) {
                        reject_request(
                            response, 400,
                            "Request body must contain exactly one field: "
                            "prompt");
                        return;
                    }
                    if (!body["prompt"].is_string()) {
                        reject_request(response, 400,
                                       "Field 'prompt' must be a string");
                        return;
                    }

                    const std::string prompt =
                        trim_copy(body["prompt"].get<std::string>());
                    if (prompt.empty() || is_whitespace_only(prompt)) {
                        reject_request(response, 422,
                                       "Field 'prompt' must not be empty");
                        return;
                    }
                    if (prompt.size() > kMaxPromptBytes) {
                        reject_request(
                            response, 422,
                            "Field 'prompt' exceeds the 32000-byte limit");
                        return;
                    }

                    metrics.record_request();

                    const auto t0 = std::chrono::steady_clock::now();
                    const FirewallResult result = firewall.scan(prompt, ml.available());
                    const auto t1 = std::chrono::steady_clock::now();
                    const double latency_ms =
                        std::chrono::duration<double, std::milli>(t1 - t0).count();

    if (result.blocked) {
                        metrics.record_blocked();
                        metrics.observe_latency_ms(latency_ms);
                        log_line("WARNING",
                                 "Prompt BLOCKED | category=" +
                                     result.category + " | reason=" +
                                     result.reason + " | length=" +
                                     std::to_string(prompt.size()));
                        send_json(response, 200,
                                  json{{"status", "blocked"},
                                       {"reason", result.reason}});
                        return;
                    }

                    // --- ML contextual check (Layer 5) ---
                    // If the ML model is available, run inference on the allowed
                    // prompt. A confidence above the threshold triggers a block.
                    const double ml_confidence = ml.available()
                                                      ? ml.infer(prompt)
                                                      : 0.0;
                    const bool ml_blocked = ml.available() &&
                                          ml_confidence > 0.65;

                    if (ml_blocked) {
                        metrics.record_blocked();
                        metrics.observe_latency_ms(latency_ms);
                        // Format the log line inline since log_line(level, message) takes
                        // only two arguments.
                        std::ostringstream _log_msg;
                        _log_msg << "Prompt ML-BLOCKED | confidence="
                                 << std::fixed << std::setprecision(2) << ml_confidence
                                 << " | length=" << (int)prompt.size();
                        log_line("WARNING", _log_msg.str());
                        send_json(response, 200,
                                  json{{"status", "blocked"},
                                       {"reason",
                                        "ML contextual detection: "
                                        "confidence " +
                                            std::to_string(ml_confidence) +
                                            " exceeds threshold 0.65"}});
                        return;
                    }

                    metrics.record_allowed();
                    metrics.observe_latency_ms(latency_ms);
                    log_line("INFO", "Prompt ALLOWED | length=" +
                                          std::to_string(prompt.size()));
                    send_json(response, 200,
                              json{{"status", "allowed"},
                                   {"response",
                                    ml.available() && ml_blocked
                                        ? "ML-blocked"
                                        : mock_llm_response(prompt)}});
                });

    const char* host_env = std::getenv("VAULT_HOST");
    const std::string host =
        (host_env != nullptr && *host_env != '\0') ? host_env : "0.0.0.0";

    int port = env_int("VAULT_PORT", 0);
    if (port == 0) {
        port = env_int("PORT", 8000);
    }
    if (port <= 0 || port > 65535) {
        log_line("ERROR", "Invalid port configured; falling back to 8000");
        port = 8000;
    }

    log_line("INFO", "Starting Vault AI Engine on http://" + host + ":" +
                         std::to_string(port));
    if (!server.listen(host, port)) {
        log_line("ERROR", "Failed to bind to " + host + ":" +
                              std::to_string(port));
        return 1;
    }
    return 0;
}
