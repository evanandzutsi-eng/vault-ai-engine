#include "vault_ai_engine/metrics.hpp"

#include <cmath>
#include <iomanip>
#include <sstream>

namespace vault_ai_engine {
namespace {

std::string format_le_value(double value) {
    if (std::floor(value) == value) {
        return std::to_string(static_cast<long long>(value));
    }
    std::ostringstream out;
    out << std::setprecision(12) << value;
    return out.str();
}

std::string format_double(double value) {
    std::ostringstream out;
    out << std::setprecision(12) << value;
    return out.str();
}

}  // namespace

Metrics::Metrics() = default;

void Metrics::record_request() {
    requests_total_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::record_blocked() {
    blocked_total_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::record_allowed() {
    allowed_total_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::observe_latency_ms(double latency_ms) {
    if (!(latency_ms >= 0.0)) {  // also catches NaN
        latency_ms = 0.0;
    }

    std::size_t bucket = kFiniteBucketCount;  // +Inf overflow bucket
    for (std::size_t i = 0; i < kFiniteBucketCount; ++i) {
        if (latency_ms <= kBucketBoundsMs[i]) {
            bucket = i;
            break;
        }
    }

    latency_bucket_counts_[bucket].fetch_add(1, std::memory_order_relaxed);
    latency_count_.fetch_add(1, std::memory_order_relaxed);

    // Nanosecond resolution keeps the millisecond sum accurate even for
    // sub-millisecond requests (round to nearest nanosecond).
    const double nanos = latency_ms * 1'000'000.0;
    const auto rounded = static_cast<std::uint64_t>(std::llround(nanos));
    latency_sum_ns_.fetch_add(rounded, std::memory_order_relaxed);
}

std::uint64_t Metrics::requests_total() const {
    return requests_total_.load(std::memory_order_relaxed);
}

std::uint64_t Metrics::blocked_total() const {
    return blocked_total_.load(std::memory_order_relaxed);
}

std::uint64_t Metrics::allowed_total() const {
    return allowed_total_.load(std::memory_order_relaxed);
}

std::uint64_t Metrics::latency_count() const {
    return latency_count_.load(std::memory_order_relaxed);
}

double Metrics::latency_sum_ms() const {
    return static_cast<double>(latency_sum_ns_.load(std::memory_order_relaxed)) /
           1'000'000.0;
}

std::uint64_t Metrics::latency_bucket_count(std::size_t index) const {
    if (index >= latency_bucket_counts_.size()) {
        return 0;
    }
    return latency_bucket_counts_[index].load(std::memory_order_relaxed);
}

std::string Metrics::render_prometheus() const {
    const std::uint64_t requests = requests_total();
    const std::uint64_t blocked = blocked_total();
    const std::uint64_t allowed = allowed_total();

    // Snapshot the histogram once so buckets, +Inf, and _count are mutually
    // consistent even if requests are being recorded concurrently.
    std::array<std::uint64_t, kFiniteBucketCount + 1> buckets{};
    for (std::size_t i = 0; i < buckets.size(); ++i) {
        buckets[i] = latency_bucket_counts_[i].load(std::memory_order_relaxed);
    }
    const double sum_ms =
        static_cast<double>(latency_sum_ns_.load(std::memory_order_relaxed)) /
        1'000'000.0;

    std::ostringstream out;

    out << "# HELP vault_requests_total Total number of POST /chat requests "
           "received by the engine (including invalid requests).\n"
        << "# TYPE vault_requests_total counter\n"
        << "vault_requests_total " << requests << '\n';

    out << "# HELP vault_blocked_total Total number of prompts blocked by the "
           "firewall.\n"
        << "# TYPE vault_blocked_total counter\n"
        << "vault_blocked_total " << blocked << '\n';

    out << "# HELP vault_allowed_total Total number of prompts allowed by the "
           "firewall.\n"
        << "# TYPE vault_allowed_total counter\n"
        << "vault_allowed_total " << allowed << '\n';

    out << "# HELP vault_latency_milliseconds Latency of POST /chat requests "
           "in milliseconds.\n"
        << "# TYPE vault_latency_milliseconds histogram\n";

    std::uint64_t cumulative = 0;
    for (std::size_t i = 0; i < kFiniteBucketCount; ++i) {
        cumulative += buckets[i];
        out << "vault_latency_milliseconds_bucket{le=\""
            << format_le_value(kBucketBoundsMs[i]) << "\"} " << cumulative
            << '\n';
    }
    cumulative += buckets[kFiniteBucketCount];
    out << "vault_latency_milliseconds_bucket{le=\"+Inf\"} " << cumulative
        << '\n';
    out << "vault_latency_milliseconds_sum " << format_double(sum_ms) << '\n';
    // Derived from the +Inf bucket so _count always matches the snapshot.
    out << "vault_latency_milliseconds_count " << cumulative << '\n';

    return out.str();
}

}  // namespace vault_ai_engine
