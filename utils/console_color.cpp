#include "console_color.h"
#include <iostream>

// Do not use ParamKit here: it is linked only to the EXE, and this file is also a part of the DLL and the static library.

namespace pesieve {
	namespace util {

		bool get_console_color(HANDLE hConsole, WORD &color)
		{
			CONSOLE_SCREEN_BUFFER_INFO info = { 0 };
			if (!GetConsoleScreenBufferInfo(hConsole, &info)) {
				return false;
			}
			color = info.wAttributes;
			return true;
		}

	};
};

void pesieve::util::print_in_color(int color, const std::string &text, bool is_error)
{
	std::ostream &stream = is_error ? std::cerr : std::cout;
	HANDLE hConsole = GetStdHandle(is_error ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);

	WORD prev_color = 0;
	// fails if there is no console, or if the output is redirected:
	const bool is_console = get_console_color(hConsole, prev_color);
	if (is_console) {
		stream << std::flush;
		SetConsoleTextAttribute(hConsole, static_cast<WORD>(color));
	}

	stream << text << std::flush;

	if (is_console) {
		SetConsoleTextAttribute(hConsole, prev_color); // back to the previous color
	}
}
