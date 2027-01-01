#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vault_ai_engine {

/// Lock-free, thread-safe metrics registry for Vault AI Engine.
///
/// Exposes the following Prometheus metrics (text exposition format 0.0.4):
///
///   vault_requests_total          counter    POST /chat requests received
///   vault_blocked_total           counter    prompts blocked by the firewall
///   vault_allowed_total           counter    prompts allowed by the firewall
///   vault_latency_milliseconds    histogram  POST /chat handler latency (ms)
///
/// All counters use relaxed atomic operations, so recording is cheap on the
/// request hot path and safe to call concurrently from cpp-httplib's worker
/// threads. Histogram buckets are stored as non-cumulative per-bucket counts
/// and converted to Prometheus' cumulative form when rendered.
class Metrics {
public:
    /// Histogram bucket upper bounds in milliseconds (the implicit +Inf bucket
    /// follows the last finite bound).
    static constexpr std::size_t kFiniteBucketCount = 13;
    static constexpr std::array<double, kFiniteBucketCount> kBucketBoundsMs{
        1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0,
        250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0};

    /// Content type required by the Prometheus text exposition format.
    static constexpr const char* kContentType =
        "text/plain; version=0.0.4; charset=utf-8";

    Metrics();

    /// Record one POST /chat request (increment `vault_requests_total`).
    void record_request();

    /// Record a blocked prompt decision (`vault_blocked_total`).
    void record_blocked();

    /// Record an allowed prompt decision (`vault_allowed_total`).
    void record_allowed();

    /// Observe a request latency in milliseconds (`vault_latency_milliseconds`).
    void observe_latency_ms(double latency_ms);

    /// Render every metric in Prometheus text exposition format, ending with a
    /// trailing newline. Safe to call concurrently with the record_* methods.
    std::string render_prometheus() const;

    // --- Snapshot accessors (used by tests and diagnostics) ---------------
    std::uint64_t requests_total() const;
    std::uint64_t blocked_total() const;
    std::uint64_t allowed_total() const;
    std::uint64_t latency_count() const;
    double latency_sum_ms() const;
    /// Non-cumulative count for bucket `index` (0..kFiniteBucketCount, where
    /// kFiniteBucketCount is the +Inf bucket).
    std::uint64_t latency_bucket_count(std::size_t index) const;

private:
    std::atomic<std::uint64_t> requests_total_{0};
    std::atomic<std::uint64_t> blocked_total_{0};
    std::atomic<std::uint64_t> allowed_total_{0};

    // Finite buckets [0, kFiniteBucketCount) plus the +Inf overflow bucket.
    std::array<std::atomic<std::uint64_t>, kFiniteBucketCount + 1>
        latency_bucket_counts_{};

    std::atomic<std::uint64_t> latency_count_{0};
    // Sum of observed latencies in nanoseconds (atomic<double> arithmetic is
    // not available until C++20, so integer nanoseconds are accumulated).
    std::atomic<std::uint64_t> latency_sum_ns_{0};
};

/// RAII helper: records the elapsed wall-clock time (in milliseconds) into a
/// Metrics histogram when the scope exits. Non-copyable and non-movable.
class ScopedLatencyTimer {
public:
    explicit ScopedLatencyTimer(Metrics& metrics)
        : metrics_(metrics), start_(std::chrono::steady_clock::now()) {}

    ~ScopedLatencyTimer() {
        const std::chrono::duration<double, std::milli> elapsed =
            std::chrono::steady_clock::now() - start_;
        metrics_.observe_latency_ms(elapsed.count() < 0.0 ? 0.0
                                                          : elapsed.count());
    }

    ScopedLatencyTimer(const ScopedLatencyTimer&) = delete;
    ScopedLatencyTimer& operator=(const ScopedLatencyTimer&) = delete;

private:
    Metrics& metrics_;
    std::chrono::steady_clock::time_point start_;
};

}  // namespace vault_ai_engine
