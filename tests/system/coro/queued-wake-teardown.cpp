/**
 * @file qbm/http/tests/system/coro/queued-wake-teardown.cpp
 * @brief A coroutine of the program's own type may be destroyed at any step of the module's waits (Huly QB-1292).
 *
 * A client's request, and a producer's wait for room in a response stream, are awaited by whatever coroutine the program
 * writes. Destroyed between the answer and the loop's next pass, a coroutine whose type is not qb's leaves no wake behind;
 * and one that goes on and queues itself keeps that wake. qb's qb_test_queued_wake.h says how a wait is driven.
 *
 *  - an operation told by a callback, what every request of the coroutine client is;
 *  - `drain()`: its producer woken as the output leaves, as the stream ends, as the peer leaves;
 *  - a second `drain()`, told at once that the stream has its producer.
 */

#include <cstddef>
#include <functional>
#include <memory>
#include <string_view>
#include <utility>

#include <gtest/gtest.h>

#include <qbm/http/http.h>

#include "qb_test_queued_wake.h"

namespace http_queued_wake_test {

using namespace qb::io::async;
using qb::test::queued_wake::wait_on;

struct HttpQueuedWake : qb::test::queued_wake::Teardown {};

/// A session as a stream sees one: it holds what the test says it holds.
struct Session {
    std::size_t held = 1000;

    using context_type = qb::http::Context<Session>;
    using stream_type  = qb::http::ResponseStream<Session>;

    bool
    stream_can_answer(context_type &) const {
        return true;
    }
    bool
    stream_request_is_head(context_type &) const {
        return false;
    }
    bool
    stream_delimits_messages() const {
        return false;
    }
    bool
    stream_head(context_type &, std::shared_ptr<stream_type>) {
        return true;
    }
    void
    stream_write(stream_type const &, std::string_view) {}
    void
    stream_write(stream_type const &, qb::http::Chunk const &) {}
    std::size_t
    stream_pending(stream_type const &) const {
        return held;
    }
    std::size_t
    stream_high_watermark() const {
        return 100;
    }
    std::size_t
    stream_write_cap() const {
        return 1000;
    }
    void
    stream_end(stream_type const &, bool) {}
    void
    stream_abort(stream_type const &) {}
};
static_assert(qb::http::streaming_session<Session>, "the stream asks this session, or the case waits for nothing");

using Stream = Session::stream_type;

/// A stream whose session holds more than its producer may add to.
struct full_stream {
    std::shared_ptr<Session> session = std::make_shared<Session>();
    std::shared_ptr<Stream>  stream =
        std::make_shared<Stream>(std::weak_ptr<Session::context_type>{}, session, qb::http::stream_framing::chunked, 0, false, 100, 1000);

    void
    empties() {
        session->held = 0;
        stream->notify_drain(0);
    }
};

/// The same, its producer parked.
struct taken_stream : full_stream {
    task<void> producer = [](Stream &stream) -> task<void> {
        static_cast<void>(co_await stream.drain());
    }(*stream);

    taken_stream() {
        producer.handle().resume();
    }
};

auto const producer_waits = [](full_stream &full) {
    return full.stream->drain();
};

QB_EVERY_STEP_OF(HttpQueuedWake, AnOperationToldByACallback, [] {
    auto told = std::make_shared<std::function<void(int &&)>>();
    return wait_on(
        told,
        [](std::function<void(int &&)> &tell) { return qb::http::async::make_awaiter<int>([&tell](auto done) { tell = std::move(done); }); },
        [](std::function<void(int &&)> &tell) {
            if (tell)
                tell(7);
        });
})
QB_EVERY_STEP_OF(HttpQueuedWake, AProducerAsTheOutputLeaves,
                 [] { return wait_on(std::make_shared<full_stream>(), producer_waits, [](full_stream &full) { full.empties(); }); })
QB_EVERY_STEP_OF(HttpQueuedWake, AProducerAsThePeerLeaves,
                 [] { return wait_on(std::make_shared<full_stream>(), producer_waits, [](full_stream &full) { full.stream->cancel(); }); })
QB_EVERY_STEP_OF(HttpQueuedWake, AProducerAsTheStreamEnds,
                 [] { return wait_on(std::make_shared<full_stream>(), producer_waits, [](full_stream &full) { full.stream->end(); }); })
QB_EVERY_STEP_OF(HttpQueuedWake, ASecondProducer, [] {
    return wait_on(
        std::make_shared<taken_stream>(), [](taken_stream &taken) { return taken.stream->drain(); },
        [](taken_stream &taken) { taken.empties(); });
})

} // namespace http_queued_wake_test
