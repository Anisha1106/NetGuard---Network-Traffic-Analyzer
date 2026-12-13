#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <optional>
#include <queue>
#include <vector>

namespace netguard {

/**
 * Thread-safe bounded MPMC FIFO queue for producer/consumer handoff.
 *
 * Shutdown guarantees:
 * - stop() sets stopped_ = true under mutex_ and wakes all blocked producers
 *   (cv_not_full_) and consumers (cv_not_empty_).
 * - Blocked producers immediately return false once stopped_ is observed.
 * - Consumers drain any items already queued before returning false when
 *   queue_.empty() && stopped_.
 */
template <typename T> class BoundedQueue {
public:
    explicit BoundedQueue(size_t max_capacity)
        : max_capacity_(std::max<size_t>(1, max_capacity)), stopped_(false) {}

    ~BoundedQueue() { stop(); }

    // Disable copy
    BoundedQueue(const BoundedQueue&) = delete;
    BoundedQueue& operator=(const BoundedQueue&) = delete;

    // Move constructor / assignment
    BoundedQueue(BoundedQueue&&) = delete;
    BoundedQueue& operator=(BoundedQueue&&) = delete;

    bool push(T item) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_not_full_.wait(lock, [this]() { return queue_.size() < max_capacity_ || stopped_; });

        if (stopped_) {
            return false;
        }

        queue_.push(std::move(item));
        lock.unlock();
        cv_not_empty_.notify_one();
        return true;
    }

    size_t push_batch(std::vector<T>& items) {
        size_t pushed = 0;
        size_t idx = 0;
        while (idx < items.size()) {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_not_full_.wait(lock, [this]() { return queue_.size() < max_capacity_ || stopped_; });

            if (stopped_) {
                return pushed;
            }

            const size_t space = max_capacity_ - queue_.size();
            const size_t chunk = std::min(space, items.size() - idx);
            for (size_t i = 0; i < chunk; ++i) {
                queue_.push(std::move(items[idx + i]));
            }
            idx += chunk;
            pushed += chunk;
            lock.unlock();
            if (chunk > 1) {
                cv_not_empty_.notify_all();
            } else {
                cv_not_empty_.notify_one();
            }
        }
        return pushed;
    }

    bool try_push(T item) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (queue_.size() >= max_capacity_ || stopped_) {
            return false;
        }

        queue_.push(std::move(item));
        lock.unlock();
        cv_not_empty_.notify_one();
        return true;
    }

    bool pop(T& item) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_not_empty_.wait(lock, [this]() { return !queue_.empty() || stopped_; });

        if (queue_.empty() && stopped_) {
            return false;
        }

        item = std::move(queue_.front());
        queue_.pop();
        lock.unlock();
        cv_not_full_.notify_one();
        return true;
    }

    bool pop_batch(std::vector<T>& out, size_t max_items) {
        out.clear();
        if (max_items == 0) {
            return !is_stopped();
        }
        std::unique_lock<std::mutex> lock(mutex_);
        cv_not_empty_.wait(lock, [this]() { return !queue_.empty() || stopped_; });

        if (queue_.empty() && stopped_) {
            return false;
        }

        const size_t count = std::min(max_items, queue_.size());
        out.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            out.push_back(std::move(queue_.front()));
            queue_.pop();
        }
        lock.unlock();
        if (count > 1) {
            cv_not_full_.notify_all();
        } else {
            cv_not_full_.notify_one();
        }
        return true;
    }

    bool try_pop(T& item) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (queue_.empty() || stopped_) {
            return false;
        }

        item = std::move(queue_.front());
        queue_.pop();
        lock.unlock();
        cv_not_full_.notify_one();
        return true;
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopped_ = true;
        }
        cv_not_empty_.notify_all();
        cv_not_full_.notify_all();
    }

    void reset() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            std::queue<T> empty_q;
            queue_.swap(empty_q);
            stopped_ = false;
        }
        cv_not_full_.notify_all();
    }

    bool is_stopped() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return stopped_;
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.empty();
    }

    size_t capacity() const { return max_capacity_; }

private:
    const size_t max_capacity_;
    std::queue<T> queue_;
    mutable std::mutex mutex_;
    std::condition_variable cv_not_full_;
    std::condition_variable cv_not_empty_;
    bool stopped_;
};

} // namespace netguard
