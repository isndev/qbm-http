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

#include <algorithm>
#include <cstddef>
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
received_trailer_lines(internal::MessageBase const &message, std::string_view const name, std::vector<std::string> const &lines) {
    if (!message._trailers.get())
        return {};
    constexpr auto text_of = [](std::string_view const said) noexcept {
        return std::hash<std::string_view>{}(said);
    };
    auto const &received = message._trailers.received();
    const auto  is_named = [name](auto const &one) noexcept {
        return utility::iequals(one.name, name);
    };
    const auto count = static_cast<std::size_t>(std::count_if(received.begin(), received.end(), is_named));

    received_lines answer;
    if (count == 0)
        return answer;
    if (count <= lines.size()) { // as they were stored, the last ones: so they stay until the program edits the field
        auto line = lines.end() - static_cast<std::ptrdiff_t>(count);
        if (std::all_of(received.begin(), received.end(), [&](auto const &one) { return !is_named(one) || text_of(*line++) == one.text; })) {
            answer.from = lines.size() - count;
            return answer;
        }
    }
    std::vector<std::size_t> came; // the texts of the section's lines of this name
    came.reserve(count);
    for (auto const &one : received)
        if (is_named(one))
            came.push_back(one.text);
    std::vector<std::pair<std::size_t, std::size_t>> said; // each line's text and place
    said.reserve(lines.size());
    for (std::size_t line = 0; line < lines.size(); ++line)
        said.emplace_back(text_of(lines[line]), line);
    std::sort(came.begin(), came.end(), std::greater<>{});
    std::sort(said.begin(), said.end(), std::greater<>{}); // the lines of one text together, the last one first
    answer.moved.resize(lines.size());
    auto next = said.begin();
    for (const auto text : came) {
        while (next != said.end() && next->first > text)
            ++next;
        if (next != said.end() && next->first == text)
            answer.moved[next++->second] = true;
    }
    return answer;
}
} // namespace detail
} // namespace qb::http
