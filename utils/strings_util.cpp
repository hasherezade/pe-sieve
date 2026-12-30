#include "strings_util.h"

#include <algorithm>
#include <cstring>

std::string pesieve::util::to_lowercase(std::string str)
{
	std::transform(str.begin(), str.end(), str.begin(), tolower);
	return str;
}

bool pesieve::util::is_cstr_equal(char const *a, char const *b, const size_t max_len)
{
	for (size_t i = 0; i < max_len; ++i) {
		if (tolower(a[i]) != tolower(b[i])) {
			return false;
		}
		if (tolower(a[i]) == '\0') break;
	}
	return true;
}

std::string pesieve::util::escape_json_string(const std::string& value)
{
	static const char hex[] = "0123456789abcdef";
	std::string escaped;
	escaped.reserve(value.size());
	for (unsigned char ch : value) {
		switch (ch) {
		case '"': escaped += "\\\""; break;
		case '\\': escaped += "\\\\"; break;
		default:
			if (ch < 0x20) {
				escaped += "\\u00";
				escaped += hex[ch >> 4];
				escaped += hex[ch & 0x0f];
			}
			else {
				escaped += static_cast<char>(ch);
			}
		}
	}
	return escaped;
}
