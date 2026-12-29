#include "values.hpp"

using nlohmann::json;
using std::string;

bool isEmptyValue(const json& value) {
    return value.is_null() ||
           (value.is_string() && value.get<string>().empty()) ||
           (value.is_array() && value.empty());
}

string textValue(const string& name, const json& value) {
    if (!value.is_string()) {
        fail("'" + name + "' needs text, got " + value.dump());
    }
    return value.get<string>();
}

string textEntry(const json& object, const char* name, const string& otherwise) {
    return object.contains(name) ? textValue(name, object[name]) : otherwise;
}

bool flagEntry(const json& object, const char* name, bool otherwise) {
    if (!object.contains(name)) {
        return otherwise;
    }
    const json& value = object[name];
    if (!value.is_boolean()) {
        fail(string("'") + name + "' needs true or false, got " + value.dump());
    }
    return value.get<bool>();
}
