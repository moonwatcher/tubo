// Takes values out of a JSON document, and says which entry is wrong when one does not fit.
#pragma once

#include "common.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <limits>
#include <string>

// null, "" and [] all mean that there is no value.
bool isEmptyValue(const nlohmann::json& value);

std::string textValue(const std::string& name, const nlohmann::json& value);

// The optional entries of an object, with what they are when they are not there.
std::string textEntry(const nlohmann::json& object, const char* name, const std::string& otherwise);
bool flagEntry(const nlohmann::json& object, const char* name, bool otherwise);

// A whole number that fits in Number.
template <typename Number>
Number wholeNumber(const std::string& name, const nlohmann::json& value) {
    const uint64_t largest = std::numeric_limits<Number>::max();
    const bool negative = value.is_number_integer() && !value.is_number_unsigned() &&
                          value.get<int64_t>() < 0;
    if (!value.is_number_integer() || negative || value.get<uint64_t>() > largest) {
        fail("'" + name + "' needs a whole number up to " + std::to_string(largest) +
             ", got " + value.dump());
    }
    return value.get<Number>();
}
