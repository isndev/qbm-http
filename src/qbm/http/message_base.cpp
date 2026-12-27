/**
 * @file qbm/http/message_base.cpp
 * @brief Out-of-line definitions for the base class of HTTP messages.
 *
 * Contains the non-inline member function bodies for the `MessageBase`
 * class declared in `message_base.h`.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "message_base.h"

#include <functional>
#include <string>
#include "utility.h"

namespace qb::http {
namespace internal {

TrailerSection::Section *
TrailerSection::create() {
    return new Section();
}

TrailerSection::Section *
TrailerSection::clone(const Section &fields) {
    return new Section(fields);
}

void
TrailerSection::destroy(Section *fields) noexcept {
    delete fields;
}

void
TrailerSection::assign(const TrailerSection &other) {
    // The copy is made first: a throwing allocation leaves this section as it was.
    Section *const copy = other._fields ? clone(*other._fields) : nullptr;
    if (_fields) {
        destroy(_fields);
    }
    _fields = copy;
}

void
MessageBase::reset() noexcept {
    this->Headers::_headers.clear();
    this->Headers::_content_type         = typename Headers::ContentType{};
    this->Headers::_content_type_derived = false;
    major_version                        = 1;
    minor_version                        = 1;
    upgrade                              = false;
    stream_id                            = 0;
    keep_alive                           = false;
    _trailers.reset();
}

const Headers &
MessageBase::trailers() const noexcept {
    if (const Headers *const fields = _trailers.get()) {
        return *fields;
    }
    static const Headers none;
    return none;
}

} // namespace internal

namespace detail {
void
store_received_trailer(internal::MessageBase &message, std::string_view name, std::string_view value) {
    message.trailers().add_header(std::string(name), std::string(value));
    // 3.x: the header fields keep receiving the trailer fields, after the header-section values.
    message.add_header(std::string(name), std::string(value));
    message._trailers.keep_received({std::string(name), std::hash<std::string_view>{}(value)});
}

received_lines
received_trailer_lines(internal::MessageBase const &message, std::string_view const name, std::vector<std::string> const &lines) noexcept {
    if (!message._trailers.get())
        return {};
    return {&message._trailers.received(), name, &lines};
}

bool
received_lines::is_received(std::size_t const line) const noexcept {
    const auto text_of = [](std::string_view const said) noexcept {
        return std::hash<std::string_view>{}(said);
    };
    const auto  text = text_of((*lines)[line]);
    std::size_t came = 0; // how many of the section's said this, less the lines behind that say it: the last ones are its own
    for (auto const &one : *received)
        came += one.text == text && utility::iequals(one.name, name) ? 1u : 0u;
    for (std::size_t behind = line + 1; came != 0 && behind < lines->size(); ++behind)
        came -= text_of((*lines)[behind]) == text ? 1u : 0u;
    return came != 0;
}
} // namespace detail
} // namespace qb::http
