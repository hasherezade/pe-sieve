#pragma once

#include <windows.h>

namespace pesieve {
	namespace util {

		typedef enum {
			INTEGRITY_UNKNOWN = -1,
			INTEGRITY_LOW = 0,
			INTEGRITY_MEDIUM, //1
			INTEGRITY_HIGH, //2
			INTEGRITY_SYSTEM //3
		} process_integrity_t;

		// Warning: leaves the current thread impersonating (see: ImpersonationGuard)
		bool set_debug_privilege();

		// Ends the impersonation that was started within the scope of this object.
		// If the thread was already impersonating before, its state is left unchanged.
		class ImpersonationGuard
		{
		public:
			ImpersonationGuard();
			~ImpersonationGuard();

		private:
			ImpersonationGuard(const ImpersonationGuard&) = delete;
			ImpersonationGuard& operator=(const ImpersonationGuard&) = delete;

			bool wasImpersonating;
		};

		process_integrity_t get_integrity_level(HANDLE hProcess);

		bool is_DEP_enabled(HANDLE hProcess);
	};
};
