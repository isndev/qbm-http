/*
 * qb - C++ Actor Framework
 * Copyright (c) 2011-2026 qb - isndev (cpp.actor). All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * See the License for the specific terms.
 */

// See public-headers.h.
#define DEBUG 0
#include "public-headers.h"

TEST(DebugMacro, DefinedToZeroIsTheApplicationsStill) {
    EXPECT_STREQ(QBM_HTTP_EXPANDED_TEXT_OF(DEBUG), "0");
}
