#pragma once
#include <windows.h>
#include <sig_finder.h>
#include "pe_sieve_types.h"
#include <vector>
#include <set>
#include "custom_mutex.h"
#define PATTERN_NOT_FOUND (-1)

namespace pesieve {
	namespace util {
		/*
		Scans the buffer of given size, in a search of the supplied pattern (using simple memcmp)
		If the number of iterations is not specified (0) it scans full space, otherwise it takes only max_iter number of steps.
		Returns the pointer to the found pattern, or nullptr if not found.
		*/
		BYTE* find_pattern(BYTE* buffer, size_t buf_size, BYTE* pattern_buf, size_t pattern_size, size_t max_iter = 0);

		/*
		Scans the buffer searching for the hardcoded 32-bit code patterns. If found, returns the match offset, otherwise returns CODE_PATTERN_NOT_FOUND
		*/
		size_t is_32bit_code(const BYTE* loadedData, size_t loadedSize);

		/*
		Scans the buffer searching for the hardcoded 64-bit code patterns. If found, returns the match offset, otherwise returns CODE_PATTERN_NOT_FOUND
		*/
		size_t is_64bit_code(const BYTE* loadedData, size_t loadedSize);

		/*
		Scans the buffer searching for any hardcoded code patterns (both 32 and 64 bit).
		*/
		bool is_code(const BYTE* loadedData, size_t loadedSize);

		bool is_executable(DWORD mapping_type, DWORD protection);

		bool is_readable(DWORD mapping_type, DWORD protection);

		bool is_normal_inaccessible(DWORD state, DWORD mapping_type, DWORD protection);
	}; // namespace util


	inline bool is_by_patterns(const t_shellc_mode& shellc_mode)
	{
		switch (shellc_mode) {
		case SHELLC_PATTERNS:
		case SHELLC_PATTERNS_OR_STATS:
		case SHELLC_PATTERNS_AND_STATS:
			return true;
		}
		return false;
	}

	// matcher:
	class PatternMatcher
	{
	public:
		bool isReady();

		size_t loadPatternFile(const char* filename);

		bool initShellcodePatterns();

		size_t findAllPatterns(BYTE* loadedData, size_t loadedSize, ::std::vector<sig_finder::Match>& allMatches);

		size_t filterCustom(::std::vector<sig_finder::Match>& allMatches, ::std::vector<sig_finder::Match>& customPatternMatches);

	protected:
		bool _isReady() { return (mainMatcher.isEnd()) ? false : true; }
		std::set<DWORD> hardcodedPatterns;
		sig_finder::Node mainMatcher;
		pesieve::util::Mutex mainMatcherMutex;
	};


}; //namespace pesieve 
