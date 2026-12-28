/**
 * @file qbm/http/detail/pattern.cpp
 * @brief The module's own reading of an ECMAScript expression, and the two ways it matches (Huly QB-1284).
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "pattern.h"
#include <algorithm>
#include <array>
#include <memory>
#include <regex>
#include <utility>
#include <vector>

namespace qb::http::detail {
namespace {

using index = std::uint32_t;

constexpr index       unbounded       = ~index{0};
constexpr std::size_t max_states      = 100000;  // libstdc++'s _GLIBCXX_REGEX_STATE_LIMIT
constexpr index       max_repeats     = 1000000; // past max_states, and far from an overflow
constexpr std::size_t steps_per_octet = 16384;   // a back-reference searched from every place of 2 KiB is judged: `(\w+)\s+\1`
constexpr std::size_t max_trail       = 1u << 18;
constexpr std::size_t inline_states   = 128;
constexpr index       the_end         = 0; // the state of a whole match; a look-ahead ends in one of its own

/// 256 octets, each in or out.
struct octets {
    std::array<std::uint64_t, 4> bits{};

    void
    add(unsigned char const c) noexcept {
        bits[c >> 6] |= std::uint64_t{1} << (c & 63);
    }
    void
    add(unsigned const first, unsigned const last) noexcept {
        for (unsigned c = first; c <= last; ++c)
            add(static_cast<unsigned char>(c));
    }
    void
    add(octets const &other) noexcept {
        for (std::size_t i = 0; i < bits.size(); ++i)
            bits[i] |= other.bits[i];
    }
    [[nodiscard]] octets
    others() const noexcept {
        octets o;
        for (std::size_t i = 0; i < bits.size(); ++i)
            o.bits[i] = ~bits[i];
        return o;
    }
    [[nodiscard]] bool
    has(unsigned char const c) const noexcept {
        return (bits[c >> 6] >> (c & 63)) & 1;
    }
    bool operator==(octets const &) const = default;
};

[[nodiscard]] bool
is_word(unsigned char const c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

/// The class of that name, in ASCII; false where there is none.
[[nodiscard]] bool
add_class(octets &set, std::string_view const name) {
    if (name == "digit" || name == "d")
        set.add('0', '9');
    else if (name == "lower")
        set.add('a', 'z');
    else if (name == "upper")
        set.add('A', 'Z');
    else if (name == "alpha")
        set.add('a', 'z'), set.add('A', 'Z');
    else if (name == "alnum")
        set.add('a', 'z'), set.add('A', 'Z'), set.add('0', '9');
    else if (name == "w")
        set.add('a', 'z'), set.add('A', 'Z'), set.add('0', '9'), set.add('_');
    else if (name == "space" || name == "s")
        set.add('\t', '\r'), set.add(' ');
    else if (name == "blank")
        set.add('\t'), set.add(' ');
    else if (name == "cntrl")
        set.add(0, 31), set.add(127);
    else if (name == "graph")
        set.add(33, 126);
    else if (name == "print")
        set.add(32, 126);
    else if (name == "punct")
        set.add(33, 47), set.add(58, 64), set.add(91, 96), set.add(123, 126);
    else if (name == "xdigit")
        set.add('0', '9'), set.add('a', 'f'), set.add('A', 'F');
    else
        return false;
    return true;
}

// ---------------------------------------------------------------------------------------------------------------------
// The expression, read into a tree
// ---------------------------------------------------------------------------------------------------------------------

enum class what : std::uint8_t { nothing, set, all, any, repeat, group, begin, end, edge, not_edge, ahead, not_ahead, again };

struct node {
    what               is     = what::nothing;
    bool               greedy = true;
    index              low    = 0; ///< repeat: at least; set: its index; group, again: its number
    index              high   = 0; ///< repeat: at most
    std::vector<index> parts{};    ///< all: one after the other; any: one of them; the others: one alone
};

struct tree {
    std::vector<node>   nodes;
    std::vector<octets> sets;
    index               root   = 0;
    index               groups = 0;
    bool                again  = false; ///< a back-reference
};

/// Reads what `std::regex` took. What a library takes and the grammar does not (`a**`, a `]` or a `}` alone, `\a`) is read
/// as that library does.
class reader {
    std::string_view _in;
    std::size_t      _at = 0;
    tree            &_out;

public:
    reader(std::string_view const in, tree &out)
        : _in(in)
        , _out(out) {}

    void
    read() {
        _out.root = any();
        if (!done())
            throw std::regex_error(std::regex_constants::error_paren);
    }

private:
    [[nodiscard]] bool
    done() const noexcept {
        return _at == _in.size();
    }
    [[nodiscard]] bool
    next_is(std::string_view const text) const noexcept {
        return _in.substr(_at).starts_with(text);
    }
    [[nodiscard]] bool
    take(std::string_view const text) noexcept {
        if (!next_is(text))
            return false;
        _at += text.size();
        return true;
    }
    [[nodiscard]] unsigned char
    take_one(std::regex_constants::error_type const missing) {
        if (done())
            throw std::regex_error(missing);
        return static_cast<unsigned char>(_in[_at++]);
    }

    index
    add(node n) {
        _out.nodes.push_back(std::move(n));
        return static_cast<index>(_out.nodes.size() - 1);
    }
    index
    add(what const is, index const part) {
        node n{.is = is};
        n.parts.push_back(part);
        return add(std::move(n));
    }
    index
    add(octets const &set) {
        auto const at = std::find(_out.sets.begin(), _out.sets.end(), set) - _out.sets.begin();
        if (at == static_cast<std::ptrdiff_t>(_out.sets.size()))
            _out.sets.push_back(set);
        return add(node{.is = what::set, .low = static_cast<index>(at)});
    }
    index
    add_octet(unsigned char const c) {
        octets set;
        set.add(c);
        return add(set);
    }

    index
    any() {
        node n{.is = what::any};
        do
            n.parts.push_back(all());
        while (take("|"));
        return n.parts.size() == 1 ? n.parts.front() : add(std::move(n));
    }

    index
    all() {
        node n{.is = what::all};
        while (!done() && !next_is("|") && !next_is(")"))
            n.parts.push_back(repeated(one()));
        return n.parts.size() == 1 ? n.parts.front() : add(std::move(n));
    }

    index
    repeated(index part) {
        for (;;) {
            node n{.is = what::repeat};
            if (take("*"))
                n.high = unbounded;
            else if (take("+"))
                n.low = 1, n.high = unbounded;
            else if (take("?"))
                n.high = 1;
            else if (take("{")) {
                n.low  = number();
                n.high = !take(",") ? n.low : next_is("}") ? unbounded : number();
                if (!take("}") || n.high < n.low)
                    throw std::regex_error(std::regex_constants::error_badbrace);
            } else
                return part;
            n.greedy = !take("?");
            n.parts.push_back(part);
            part = add(std::move(n));
        }
    }

    index
    number() {
        if (done() || _in[_at] < '0' || _in[_at] > '9')
            throw std::regex_error(std::regex_constants::error_badbrace);
        index value = 0;
        for (; !done() && _in[_at] >= '0' && _in[_at] <= '9'; ++_at)
            value = std::min<index>(value * 10 + static_cast<index>(_in[_at] - '0'), max_repeats);
        return value;
    }

    index
    one() {
        unsigned char const c = take_one(std::regex_constants::error_escape);
        switch (c) {
            case '^':
                return add(node{.is = what::begin});
            case '$':
                return add(node{.is = what::end});
            case '.': {
                octets line_ends;
                line_ends.add('\n');
                line_ends.add('\r');
                return add(line_ends.others());
            }
            case '(':
                return in_parentheses();
            case '[':
                return add(in_brackets());
            case '\\':
                return escaped();
            case '*':
            case '+':
            case '?':
            case '{':
                throw std::regex_error(std::regex_constants::error_badrepeat);
            default:
                return add_octet(c);
        }
    }

    index
    in_parentheses() {
        what  is     = what::group;
        index number = 0;
        if (take("?:"))
            is = what::all;
        else if (take("?="))
            is = what::ahead;
        else if (take("?!"))
            is = what::not_ahead;
        else
            number = ++_out.groups;
        index const part = any();
        if (!take(")"))
            throw std::regex_error(std::regex_constants::error_paren);
        if (is == what::all)
            return part;
        index const n     = add(is, part);
        _out.nodes[n].low = number;
        return n;
    }

    /// The octet an escape spells: `\n`, `\x41`, `\cJ`, `\-`.
    unsigned char
    escaped_octet(unsigned char const c) {
        switch (c) {
            case '0':
                return 0;
            case 'f':
                return '\f';
            case 'n':
                return '\n';
            case 'r':
                return '\r';
            case 't':
                return '\t';
            case 'v':
                return '\v';
            case 'c':
                return static_cast<unsigned char>(take_one(std::regex_constants::error_escape) % 32);
            case 'x':
            case 'u': { // the low octet of `\u....`, as the libraries keep it
                unsigned value = 0;
                for (int i = c == 'x' ? 2 : 4; i > 0; --i) {
                    unsigned char const h = take_one(std::regex_constants::error_escape);
                    if (h >= '0' && h <= '9')
                        value = value * 16 + (h - '0');
                    else if ((h | 32) >= 'a' && (h | 32) <= 'f')
                        value = value * 16 + ((h | 32) - 'a' + 10);
                    else
                        throw std::regex_error(std::regex_constants::error_escape);
                }
                return static_cast<unsigned char>(value);
            }
            default:
                return c;
        }
    }

    /// `\d`, `\W` and the like; false where @p c spells none.
    [[nodiscard]] static bool
    add_escaped_class(octets &set, unsigned char const c) {
        char const name = static_cast<char>(c | 32);
        if (name != 'd' && name != 's' && name != 'w')
            return false;
        octets named;
        static_cast<void>(add_class(named, {&name, 1}));
        set.add(c == static_cast<unsigned char>(name) ? named : named.others());
        return true;
    }

    index
    escaped() {
        unsigned char const c = take_one(std::regex_constants::error_escape);
        if (c == 'b' || c == 'B')
            return add(node{.is = c == 'b' ? what::edge : what::not_edge});
        if (c >= '1' && c <= '9') {
            --_at;
            index const number_of = number();
            if (number_of > _out.groups)
                throw std::regex_error(std::regex_constants::error_backref);
            _out.again = true;
            return add(node{.is = what::again, .low = number_of});
        }
        if (octets set; add_escaped_class(set, c))
            return add(set);
        return add_octet(escaped_octet(c));
    }

    octets
    in_brackets() {
        octets     set;
        bool const others = take("^");
        while (!take("]")) {
            unsigned char first = 0;
            if (!in_class(set, first))
                continue;
            if (!next_is("-") || next_is("-]")) {
                set.add(first);
                continue;
            }
            ++_at;
            unsigned char last = 0;
            if (!in_class(set, last)) {
                set.add(first);
                set.add('-');
            } else if (first <= last)
                set.add(first, last);
            else { // taken by a library that compares signed octets: from there up, then from the lowest
                set.add(first, 255);
                set.add(0, last);
            }
        }
        return others ? set.others() : set;
    }

    /// One member of `[...]`: true for an octet, told in @p c; false for a class, put in @p set.
    bool
    in_class(octets &set, unsigned char &c) {
        c = take_one(std::regex_constants::error_brack);
        if (c == '\\') {
            c = take_one(std::regex_constants::error_escape);
            if (add_escaped_class(set, c))
                return false;
            c = c == 'b' ? static_cast<unsigned char>('\b') : escaped_octet(c);
            return true;
        }
        if (c != '[' || done() || (_in[_at] != ':' && _in[_at] != '.' && _in[_at] != '='))
            return true;
        char const  kind    = _in[_at++];
        char const  close[] = {kind, ']'};
        auto const  end     = _in.find(std::string_view(close, 2), _at);
        std::string name(_in.substr(_at, end == std::string_view::npos ? end : end - _at));
        if (end == std::string_view::npos)
            throw std::regex_error(std::regex_constants::error_brack);
        _at = end + 2;
        if (kind == ':') {
            for (char &letter : name)
                if (letter >= 'A' && letter <= 'Z')
                    letter = static_cast<char>(letter | 32);
            if (!add_class(set, name))
                throw std::regex_error(std::regex_constants::error_ctype);
            return false;
        }
        if (name.size() != 1) // the library's own table: `[.hyphen.]`
            name = std::regex_traits<char>().lookup_collatename(name.begin(), name.end());
        if (name.size() != 1)
            throw std::regex_error(std::regex_constants::error_collate);
        c = static_cast<unsigned char>(name.front());
        return true;
    }
};

// ---------------------------------------------------------------------------------------------------------------------
// The states a match goes through
// ---------------------------------------------------------------------------------------------------------------------

enum class op : std::uint8_t { set, run, split, begin, end, edge, not_edge, ahead, not_ahead, accept, keep, forget, moved, again };

/// A `run` is a set that an unbounded repeat holds alone (`[a-z]+`, `.*`): an octet it takes leaves it waiting for the next
/// one, and `next` is where the repeat goes on, not the split the repeat comes back to. Written where every way advances
/// at once, never for a back-reference.
struct state {
    op    is   = op::accept;
    index next = 0;
    index arg  = 0; ///< set, run: its index; split: the other way; ahead: its table or its first state; the last four: a slot or a group
    index to   = 0; ///< forget: past the last group; moved: where a loop goes on once a turn took nothing
};

} // namespace

struct pattern::program {
    std::vector<state>  states;
    std::vector<octets> sets;
    std::vector<index>  aheads; ///< where the reading of each look-ahead starts, from the text's end back; inner ones first
    index               start    = 0;
    index               slots    = 0;     ///< back-references alone: two for each group, one for each loop
    bool                anchored = false; ///< it can start at the text's start alone
    bool                again    = false; ///< a back-reference: one way after the other
};

namespace {

/// Writes a tree's states, the last first: each part is given the state that follows it.
class writer {
    tree const        &_in;
    pattern::program  &_out;
    bool const         _again;
    std::vector<index> _bodies; ///< for each look-ahead of the tree, what asks for it, once written

public:
    writer(tree const &in, pattern::program &out)
        : _in(in)
        , _out(out)
        , _again(in.again)
        , _bodies(in.nodes.size(), unbounded) {
        _out.slots = _again ? 2 * in.groups + 2 : 0;
        _out.start = write(in.root, add(op::accept, 0), false);
    }

    [[nodiscard]] bool
    anchored(index const at) const {
        node const &n = _in.nodes[at];
        switch (n.is) {
            case what::begin:
                return true;
            case what::group:
                return anchored(n.parts.front());
            case what::all:
                return !n.parts.empty() && anchored(n.parts.front());
            case what::any:
                return std::all_of(n.parts.begin(), n.parts.end(), [this](index const part) { return anchored(part); });
            case what::repeat:
                return n.low > 0 && anchored(n.parts.front());
            default:
                return false;
        }
    }

private:
    index
    add(op const is, index const next, index const arg = 0, index const to = 0) {
        if (_out.states.size() == max_states)
            throw std::regex_error(std::regex_constants::error_space);
        _out.states.push_back({is, next, arg, to});
        return static_cast<index>(_out.states.size() - 1);
    }

    /// The first state of the part @p at, which goes on at @p next. @p back: read from the text's end to its start.
    index
    write(index const at, index next, bool const back) {
        node const &n = _in.nodes[at];
        switch (n.is) {
            case what::nothing:
                return next;
            case what::set:
                return add(op::set, next, n.low);
            case what::all:
                if (back)
                    for (index const part : n.parts)
                        next = write(part, next, back);
                else
                    for (std::size_t i = n.parts.size(); i > 0; --i)
                        next = write(n.parts[i - 1], next, back);
                return next;
            case what::any: {
                index first = write(n.parts.back(), next, back);
                for (std::size_t i = n.parts.size() - 1; i > 0; --i) {
                    index const way = write(n.parts[i - 1], next, back);
                    first           = add(op::split, way, first);
                }
                return first;
            }
            case what::repeat:
                return write_repeat(n, next, back);
            case what::group:
                if (!_again)
                    return write(n.parts.front(), next, back);
                return add(op::keep, write(n.parts.front(), add(op::keep, next, 2 * n.low + 1), back), 2 * n.low);
            case what::begin:
                return add(op::begin, next);
            case what::end:
                return add(op::end, next);
            case what::edge:
                return add(op::edge, next);
            case what::not_edge:
                return add(op::not_edge, next);
            case what::ahead:
            case what::not_ahead: {
                // What follows is asked at a place whichever way the text is read. Read from the end of the text back, once,
                // it is known for every place; with a back-reference, it is tried there and then.
                // Written once: what follows the look-ahead does not change what it asks for, and a repeat writes it again.
                if (_bodies[at] == unbounded) {
                    index const body = write(n.parts.front(), add(op::accept, 0), !_again);
                    _bodies[at]      = _again ? body : static_cast<index>(_out.aheads.size());
                    if (!_again)
                        _out.aheads.push_back(body);
                }
                return add(n.is == what::ahead ? op::ahead : op::not_ahead, next, _bodies[at]);
            }
            case what::again:
                return add(op::again, next, n.low);
        }
        return next;
    }

    index
    write_repeat(node const &n, index const next, bool const back) {
        index const part = n.parts.front();
        index       at   = next;
        if (n.high == unbounded) {
            index const loop = add(op::split, 0, 0);
            index       body = 0;
            if (_again) { // a turn that takes nothing is the last one; its groups are forgotten as it starts
                index const slot = _out.slots++;
                body             = write_turn(part, add(op::moved, loop, slot, next), back);
                body             = add(op::keep, body, slot);
            } else {
                body = write(part, loop, back);
                if (state &alone = _out.states[body]; alone.is == op::set && alone.next == loop)
                    alone = {op::run, next, alone.arg};
            }
            _out.states[loop].next = n.greedy ? body : next;
            _out.states[loop].arg  = n.greedy ? next : body;
            at                     = loop;
        } else
            for (index i = n.low; i < n.high; ++i) {
                index const turn = write_turn(part, at, back);
                if (turn == at)
                    break; // nothing to repeat
                at = add(op::split, n.greedy ? turn : next, n.greedy ? next : turn);
            }
        for (index i = 0; i < n.low; ++i) {
            index const turn = write_turn(part, at, back);
            if (turn == at)
                break;
            at = turn;
        }
        return at;
    }

    index
    write_turn(index const part, index const next, bool const back) {
        index const turn = write(part, next, back);
        if (!_again)
            return turn;
        index low = unbounded, high = 0;
        groups_in(part, low, high);
        return low > high ? turn : add(op::forget, turn, low, high + 1);
    }

    void
    groups_in(index const at, index &low, index &high) const {
        node const &n = _in.nodes[at];
        if (n.is == what::group) {
            low  = std::min(low, n.low);
            high = std::max(high, n.low);
        }
        for (index const part : n.parts)
            groups_in(part, low, high);
    }
};

[[nodiscard]] bool
at_edge(std::string_view const text, std::size_t const at) noexcept {
    bool const before = at > 0 && is_word(static_cast<unsigned char>(text[at - 1]));
    bool const after  = at < text.size() && is_word(static_cast<unsigned char>(text[at]));
    return before != after;
}

/// Whether the text at @p at is what a state that takes no octet asks for.
[[nodiscard]] bool
holds(op const is, std::string_view const text, std::size_t const at) noexcept {
    switch (is) {
        case op::begin:
            return at == 0;
        case op::end:
            return at == text.size();
        case op::edge:
            return at_edge(text, at);
        default:
            return !at_edge(text, at);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Every way at once
// ---------------------------------------------------------------------------------------------------------------------

class walk {
    pattern::program const  &_program;
    std::string_view const   _text;
    index                    _within[3 * inline_states]; ///< the memory of a pattern of `inline_states` at most
    std::unique_ptr<index[]> _more;
    index                   *_seen;      ///< the round a state was last entered in
    index                   *_waiting;   ///< the states that wait for the octet at hand
    index                   *_pending;   ///< the states to enter: a split's other way, what follows an octet taken
    index                    _round = 0; ///< the last round of the last reading
    std::vector<char>        _ahead;     ///< for each look-ahead, its answer at each place of the text

public:
    walk(pattern::program const &program, std::string_view const text)
        : _program(program)
        , _text(text) {
        std::size_t const states = program.states.size();
        index            *memory = _within;
        if (states > inline_states) {
            _more  = std::make_unique_for_overwrite<index[]>(3 * states);
            memory = _more.get();
        }
        _seen    = memory;
        _waiting = memory + states;
        _pending = memory + 2 * states;
        std::fill_n(_seen, states, 0);
        if (!program.aheads.empty()) {
            _ahead.resize(program.aheads.size() * (text.size() + 1));
            for (std::size_t i = 0; i < program.aheads.size(); ++i)
                look_ahead(i);
        }
    }

    [[nodiscard]] bool
    run(bool const whole) {
        std::size_t const size = _text.size();
        return read<false>(_program.start, !whole && !_program.anchored,
                           [whole, size](std::size_t const at, bool const accepted) noexcept { return accepted && (!whole || at == size); });
    }

private:
    /// Whether what the look-ahead @p i asks for starts at a place, for every place: its reversed states read the text from
    /// its end, a new way started at each place.
    void
    look_ahead(std::size_t const i) noexcept {
        char *const answers = _ahead.data() + i * (_text.size() + 1);
        static_cast<void>(read<true>(_program.aheads[i], true, [answers](std::size_t const at, bool const accepted) noexcept {
            answers[at] = accepted;
            return false;
        }));
    }

    /**
     * @brief Reads the text one octet after the other, from its end when @p Back, every way from the state @p first at once.
     *
     * @param everywhere A way starts at each place, not at the first alone.
     * @param found Told, at each place, whether a way ends there; it stops the reading by answering true.
     * @return What @p found answered last: false when the text, or every way, came to its end.
     *
     * A round is one place of the text. The whole reading is this one loop, with what it reads and writes at each octet in
     * locals: a compiler that does not tell the types apart (cl) takes a store through `seen` or `waiting` for one to any
     * member, and reads the members again after it. A way is followed from state to state, and the other way of a split
     * alone goes through `pending`; a `run` that took an octet waits again where it is.
     */
    template <bool Back, typename Found>
    [[nodiscard]] bool
    read(index const first, bool const everywhere, Found const found) noexcept {
        state const *const  states  = _program.states.data();
        octets const *const sets    = _program.sets.data();
        std::size_t const   size    = _text.size();
        std::size_t const   last    = Back ? 0 : size;
        index *const        seen    = _seen;
        index *const        waiting = _waiting;
        index *const        pending = _pending;
        index               round   = _round + 1;
        std::size_t         wait    = 0; // the states in `waiting`: each at most once
        std::size_t         left    = 0; // the states in `pending`: at most one for each state that takes an octet or splits
        bool                stopped = false;
        pending[left++]             = first;
        for (std::size_t at = size - last;; Back ? --at : ++at) {
            // The ways into this place, each followed as far as it goes without an octet.
            bool accepted = false;
            while (left > 0) {
                index i = pending[--left];
                while (seen[i] != round) {
                    seen[i]        = round;
                    state const &s = states[i];
                    if (s.is == op::set || s.is == op::run) {
                        waiting[wait++] = i;
                        break;
                    }
                    if (s.is == op::accept) {
                        accepted = true;
                        break;
                    }
                    if (s.is == op::split)
                        pending[left++] = s.arg;
                    else if (s.is == op::ahead || s.is == op::not_ahead) {
                        if ((_ahead[s.arg * (size + 1) + at] != 0) != (s.is == op::ahead))
                            break;
                    } else if (!holds(s.is, _text, at))
                        break;
                    i = s.next;
                }
            }
            stopped = found(at, accepted);
            if (stopped || at == last || (wait == 0 && !everywhere))
                break;
            // The ways that wait are shown the octet at hand: those it takes go on at the next place, in the next round.
            unsigned char const c = static_cast<unsigned char>(_text[Back ? at - 1 : at]);
            ++round;
            for (std::size_t shown = 0, end = std::exchange(wait, 0); shown < end; ++shown) {
                index const  i = waiting[shown];
                state const &s = states[i];
                if (!sets[s.arg].has(c))
                    continue;
                if (s.is == op::run) { // it waits again: no state of the new round is entered yet, and it waited once
                    seen[i]         = round;
                    waiting[wait++] = i;
                }
                pending[left++] = s.next;
            }
            if (everywhere)
                pending[left++] = first;
        }
        _round = round;
        return stopped;
    }
};

// ---------------------------------------------------------------------------------------------------------------------
// One way after the other, for a back-reference
// ---------------------------------------------------------------------------------------------------------------------

class trial {
    static constexpr std::size_t none = ~std::size_t{0};

    enum class kind : std::uint8_t { way, value, ahead, not_ahead };
    /// What to go back to: another way; a slot's former value; a look-ahead under way.
    struct mark {
        kind        is;
        index       what; ///< a state, or a slot
        std::size_t at;   ///< a place in the text, or the value
    };

    pattern::program const  &_program;
    std::string_view const   _text;
    std::vector<std::size_t> _slots;
    std::vector<mark>        _trail;
    std::size_t              _steps;

public:
    trial(pattern::program const &program, std::string_view const text)
        : _program(program)
        , _text(text)
        , _slots(program.slots, none)
        , _steps(steps_per_octet * (text.size() + 1)) {}

    [[nodiscard]] pattern_answer
    run(bool const whole) {
        std::size_t const last = whole || _program.anchored ? 0 : _text.size();
        for (std::size_t from = 0; from <= last; ++from)
            if (auto const answer = run_from(from, whole); answer != pattern_answer::no)
                return answer;
        return pattern_answer::no;
    }

private:
    void
    set(index const slot, std::size_t const value) {
        _trail.push_back({kind::value, slot, _slots[slot]});
        _slots[slot] = value;
    }

    /// Goes back to the last way not tried; false when there is none.
    [[nodiscard]] bool
    back(index &i, std::size_t &at) noexcept {
        while (!_trail.empty()) {
            mark const m = _trail.back();
            _trail.pop_back();
            switch (m.is) {
                case kind::value:
                    _slots[m.what] = m.at;
                    break;
                case kind::ahead: // what it asks for is not there
                    break;
                case kind::way:
                    i  = m.what;
                    at = m.at;
                    return true;
                case kind::not_ahead: // nor here, as it should be
                    i  = _program.states[m.what].next;
                    at = m.at;
                    return true;
            }
        }
        return false;
    }

    /// What the look-ahead under way asks for is there. @return whether that is what it wanted.
    [[nodiscard]] bool
    found_ahead(index &i, std::size_t &at) noexcept {
        std::size_t open = _trail.size();
        while (_trail[open - 1].is != kind::ahead && _trail[open - 1].is != kind::not_ahead)
            --open;
        mark const m = _trail[open - 1];
        if (m.is == kind::not_ahead) {
            while (_trail.size() >= open) {
                if (_trail.back().is == kind::value)
                    _slots[_trail.back().what] = _trail.back().at;
                _trail.pop_back();
            }
            return false;
        }
        // Its other ways are given up; the groups it set stay, and are put back with the way that led here.
        _trail.erase(std::remove_if(_trail.begin() + static_cast<std::ptrdiff_t>(open - 1), _trail.end(),
                                    [](mark const &k) { return k.is != kind::value; }),
                     _trail.end());
        i  = _program.states[m.what].next;
        at = m.at;
        return true;
    }

    [[nodiscard]] pattern_answer
    run_from(std::size_t at, bool const whole) {
        index i = _program.start;
        for (;; --_steps) {
            if (_steps == 0 || _trail.size() > max_trail)
                return pattern_answer::given_up;
            state const &s    = _program.states[i];
            bool         goes = true;
            switch (s.is) {
                case op::set:
                    goes = at < _text.size() && _program.sets[s.arg].has(static_cast<unsigned char>(_text[at]));
                    at += goes;
                    break;
                case op::split:
                    _trail.push_back({kind::way, s.arg, at});
                    break;
                case op::keep:
                    set(s.arg, at);
                    break;
                case op::forget:
                    for (index slot = 2 * s.arg; slot < 2 * s.to; ++slot)
                        if (_slots[slot] != none)
                            set(slot, none);
                    break;
                case op::moved:
                    if (_slots[s.arg] == at) {
                        i = s.to;
                        continue;
                    }
                    break;
                case op::again: {
                    std::size_t const from = _slots[2 * s.arg], to = _slots[2 * s.arg + 1];
                    // A group that took no part matches nothing, not the empty text the standard says: so answered
                    // libstdc++ and libc++.
                    goes = from != none && to != none && _text.substr(at).starts_with(_text.substr(from, to - from));
                    at += goes ? to - from : 0;
                    break;
                }
                case op::ahead:
                case op::not_ahead:
                    _trail.push_back({s.is == op::ahead ? kind::ahead : kind::not_ahead, i, at});
                    i = s.arg;
                    continue;
                case op::accept:
                    if (i != the_end) {
                        if (found_ahead(i, at))
                            continue;
                    } else if (!whole || at == _text.size())
                        return pattern_answer::yes;
                    goes = false;
                    break;
                default:
                    goes = holds(s.is, _text, at);
            }
            if (goes)
                i = s.next;
            else if (!back(i, at))
                return pattern_answer::no;
        }
    }
};

} // namespace

pattern::pattern(std::string const &source) {
    // The library reads it first: what it refuses, it refuses with its own words, and is nothing to read here.
    static_cast<void>(std::regex(source, std::regex_constants::ECMAScript));
    tree read;
    reader(source, read).read();
    auto         out = std::make_shared<program>();
    writer const written(read, *out);
    out->sets     = std::move(read.sets);
    out->anchored = written.anchored(read.root);
    out->again    = read.again;
    _program      = std::move(out);
}

pattern_answer
pattern::matches(std::string_view const text) const {
    if (_program->again)
        return trial(*_program, text).run(true);
    return walk(*_program, text).run(true) ? pattern_answer::yes : pattern_answer::no;
}

pattern_answer
pattern::found_in(std::string_view const text) const {
    if (_program->again)
        return trial(*_program, text).run(false);
    return walk(*_program, text).run(false) ? pattern_answer::yes : pattern_answer::no;
}

} // namespace qb::http::detail
