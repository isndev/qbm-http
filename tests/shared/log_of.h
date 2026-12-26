/**
 * @file log_of.h (qbm-http tests)
 * @brief What the process logs while a test's body runs, read back as text.
 *
 * The log is the process's: `log_of()` gives the body a file of its own, INFO lines included, then the process's own file
 * and threshold again. qb::io::log::init() closes and drains the logger it replaces before it returns, so that the file is
 * whole when it is read. A build without the logger (`QB_WITH_LOGGING` off) has nothing to read: a case that calls it
 * stands under that macro.
 *
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 */
#pragma once

#ifdef QB_WITH_LOGGING

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <functional>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>

#include <gtest/gtest.h>

#include <qb/io.h>

namespace log_of_test {

/// The current threshold of the process's log: the lowest level it writes.
[[nodiscard]] inline qb::io::log::Level
log_level() {
    for (const auto level : {qb::io::log::Level::DEBUG, qb::io::log::Level::VERBOSE, qb::io::log::Level::INFO, qb::io::log::Level::WARN})
        if (nanolog::is_logged(level))
            return level;
    return qb::io::log::Level::CRIT;
}

/// What the process logged while @p body ran, from INFO up.
[[nodiscard]] inline std::string
log_of(std::function<void()> const &body) {
    const auto      dir = std::filesystem::temp_directory_path() / ("qbm-http-log-of-" + std::to_string(std::random_device{}()));
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::create_directory(dir, ec)) << ec.message();
    const auto base  = dir / "capture";
    const auto level = log_level();
    qb::io::log::init(base.string(), 64); // 64 MB: one file, whatever a body logs
    qb::io::log::setLevel(qb::io::log::Level::INFO);
    EXPECT_TRUE(nanolog::log_file_opened());
    body();
    qb::io::log::init("./qb", 512); // the process's own, as LogInitializer opens it
    qb::io::log::setLevel(level);
    std::string content;
    {
        std::ifstream      in(base.string() + ".1.log", std::ios::binary);
        std::ostringstream bytes;
        bytes << in.rdbuf();
        content = bytes.str();
    }
    std::filesystem::remove_all(dir, ec);
    return content;
}

/// How many times @p needle stands in @p text.
[[nodiscard]] inline std::size_t
occurrences(std::string_view const text, std::string_view const needle) {
    std::size_t n = 0;
    for (std::size_t at = text.find(needle); at != std::string_view::npos; at = text.find(needle, at + needle.size()))
        ++n;
    return n;
}

} // namespace log_of_test

#endif // QB_WITH_LOGGING
