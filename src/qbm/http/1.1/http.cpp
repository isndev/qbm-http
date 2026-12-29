/**
 * @file qbm/http/1.1/http.cpp
 * @brief HTTP/1.1 server explicit template instantiation.
 *
 * The previously hosted synchronous client helpers
 * (`qb::http::GET/POST/PUT/...` returning `Response`) have been removed.
 * The inline overloads in `qbm/http/1.1/http.h` wrap the callback
 * functions in `qb::http`. Awaiting a request gives the caller
 * a `qb::http::async::Reply`.
 *
 * See `qbm/http/coro.h` for the awaiter and
 * the module guide `readme/14-async-http-client.md` for examples.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "../http.h"

namespace qb::http {

[[nodiscard]] std::string
host_header_value(const qb::io::uri &uri) {
    // The authority every protocol writes: one writer for Host and :authority (Huly QB-1064).
    return origin::authority(uri);
}

template class Server<DefaultSession>;
} // namespace qb::http
