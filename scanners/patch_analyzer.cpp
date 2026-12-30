#include "patch_analyzer.h"
//---
using namespace pesieve;

template <typename DELTA_T>
ULONGLONG pesieve::PatchAnalyzer::getJmpDestAddr(ULONGLONG currVA, int instrLen, DELTA_T lVal)
{
	// the displacement is signed, relative to the end of the instruction
	const LONGLONG delta = static_cast<LONGLONG>(instrLen) + static_cast<LONGLONG>(static_cast<int>(lVal));
	const ULONGLONG addr = currVA + delta;
	if (!isModule64bit) {
		return addr & 0xFFFFFFFF; // in 32-bit code the address wraps around
	}
	return addr;
}

size_t pesieve::PatchAnalyzer::parseShortJmp(PatchList::Patch &patch, BYTE* patch_ptr, ULONGLONG patch_va)
{
	const size_t instr_size = 2;
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, instr_size)) {
		return 0;
	}
	BYTE *lval = reinterpret_cast<BYTE*>((ULONG_PTR)patch_ptr + 1);
	ULONGLONG addr = getJmpDestAddr<signed char>(patch_va, instr_size, static_cast<signed char>(*lval));

	patch.setHookTarget(addr);
	return instr_size;
}

size_t pesieve::PatchAnalyzer::parseJmp(PatchList::Patch &patch, BYTE* patch_ptr, ULONGLONG patch_va)
{
	const size_t instr_size = 5;
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, instr_size)) {
		return 0;
	}
	DWORD *lval = reinterpret_cast<DWORD*>((ULONG_PTR) patch_ptr + 1);
	ULONGLONG addr = getJmpDestAddr<DWORD>(patch_va, instr_size, (*lval));

	patch.setHookTarget(addr);
	return instr_size;
}

size_t pesieve::PatchAnalyzer::parseJmpViaAddr(PatchList::Patch &patch, BYTE* patch_ptr, ULONGLONG patch_va)
{
	const size_t instr_size = 6;
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, instr_size)) {
		return 0;
	}
	DWORD *lval = reinterpret_cast<DWORD*>((ULONG_PTR)patch_ptr + 2);
	if (!isModule64bit) { //32bit
		patch.setHookTarget(*lval, false);
	}
	else { //64bit
		const size_t full_size = instr_size + sizeof(ULONGLONG);
		if (*lval == 0 && peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, full_size)) {
			// the target is stored directly after the instruction, as a part of the hook
			ULONGLONG *target = reinterpret_cast<ULONGLONG*>((ULONG_PTR)patch_ptr + instr_size);
			patch.setHookTarget(*target);
			return full_size;
		}
		ULONGLONG addr = getJmpDestAddr<DWORD>(patch_va, instr_size, (*lval));
		patch.setHookTarget(addr, false);
	}
	return instr_size;
}

size_t pesieve::PatchAnalyzer::parseMovJmp(PatchList::Patch &patch, BYTE* patch_ptr, bool is_long)
{
	size_t mov_instr_len = is_long ? 9 : 5;
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, mov_instr_len + 2)) {
		return 0;
	}

	BYTE* jmp_ptr = patch_ptr + mov_instr_len; // next instruction
	bool is_mov_ext = false; // is the register extended
	if (is64Modifier(*patch_ptr)) {
		is_mov_ext = (*patch_ptr & 1) ? true : false;
		patch_ptr++;
		jmp_ptr++;
		mov_instr_len++; // add length of modifier
	}
	
	DWORD reg_id0 = patch_ptr[0] - 0xB8;
	if (is_mov_ext) reg_id0 += 8; // R8-R15

	// before call/jmp there can be also the modifier...
	bool is_jmp_ext = false; // is the register extended
	if (is64Modifier(*jmp_ptr)) {
		is_jmp_ext = (*jmp_ptr & 1) ? true : false;
		jmp_ptr++;
		mov_instr_len++; // add length of modifier
	}
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, jmp_ptr, 2)) {
		return 0;
	}
	DWORD reg_id1 = 0;
	if (jmp_ptr[0] == 0xFF && jmp_ptr[1] >= 0xE0 && jmp_ptr[1] <= 0xE7 ) { // jmp reg
		//jmp reg
		reg_id1 = jmp_ptr[1] - 0xE0;
	} else if (jmp_ptr[0] == 0xFF && jmp_ptr[1] >= 0xD0 && jmp_ptr[1] <= 0xD7 ) { // call reg
		//call reg
		reg_id1 = jmp_ptr[1] - 0xD0;
	} else if (jmp_ptr[0] >= 0x50 && jmp_ptr[0] <= 0x57 && jmp_ptr[1] == 0xC3) { // push reg; ret
		reg_id1 = jmp_ptr[0] - 0x50;
	} else {
#ifdef _DEBUG
		std::cerr << "It is not MOV->JMP" << std::hex << (DWORD)jmp_ptr[0] << std::endl;
#endif
		return 0;
	}
	if (is_jmp_ext) reg_id1 += 8; // R8-R15

	if (reg_id1 != reg_id0) {
#ifdef _DEBUG
		std::cerr << "MOV->JMP : reg mismatch" << std::endl;
#endif
		return 0;
	}
	size_t patch_size = mov_instr_len;
	ULONGLONG addr = 0;
	if (!is_long) { //32bit
		DWORD *lval = reinterpret_cast<DWORD*>((ULONG_PTR) patch_ptr + 1);
		addr = *lval;
	} else { //64bit
		ULONGLONG *lval = reinterpret_cast<ULONGLONG*>((ULONG_PTR) patch_ptr + 1);
		addr = *lval;
	}
	patch_size += 2; //add jump reg size
	patch.setHookTarget(addr);
#ifdef _DEBUG
	std::cout << "----> Target: " << std::hex << addr << std::endl;
#endif
	return patch_size;
}

size_t pesieve::PatchAnalyzer::parsePushRet(PatchList::Patch &patch, BYTE* patch_ptr)
{
	size_t instr_size = 5;
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, instr_size + 1)) {
		return 0;
	}
	const BYTE mov_hi[] = { 0xC7, 0x44, 0x24, 0x04 }; // mov dword ptr [rsp+4], imm32
	const size_t full_size = instr_size + sizeof(mov_hi) + sizeof(DWORD) + 1;
	if (isModule64bit
		&& peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, full_size)
		&& ::memcmp(patch_ptr + instr_size, mov_hi, sizeof(mov_hi)) == 0
		&& patch_ptr[full_size - 1] == 0xC3)
	{
		// the 64-bit address is stored on the stack in two parts
		const DWORD lo = *reinterpret_cast<DWORD*>((ULONG_PTR) patch_ptr + 1);
		const DWORD hi = *reinterpret_cast<DWORD*>((ULONG_PTR) patch_ptr + instr_size + sizeof(mov_hi));
		patch.setHookTarget((static_cast<ULONGLONG>(hi) << 32) | lo);
		return full_size;
	}
	BYTE* ret_ptr = reinterpret_cast<BYTE*>((ULONG_PTR) patch_ptr + instr_size); // next instruction
	if (ret_ptr[0] != 0xC3) {
		return 0; // this is not push->ret
	}
	instr_size++;
	DWORD *lval = reinterpret_cast<DWORD*>((ULONG_PTR) patch_ptr + 1);
	ULONGLONG addr = *lval;
	if (isModule64bit) {
		// in 64-bit code the pushed value is sign-extended
		addr = static_cast<ULONGLONG>(static_cast<LONGLONG>(static_cast<int>(*lval)));
	}
	patch.setHookTarget(addr);
	return instr_size;
}

bool pesieve::PatchAnalyzer::is64Modifier(BYTE op)
{
	if (!isModule64bit) return false;
	if (op >= 0x40 && op <= 0x4F) { // modifier
		return true;
	}
	return false;
}

bool pesieve::PatchAnalyzer::isLongModifier(BYTE op)
{
	if (!isModule64bit) return false;
	if (op >= 0x48 && op <= 0x4F) { // modifier
		return true;
	}
	return false;
}

size_t pesieve::PatchAnalyzer::_analyzeHook(PatchList::Patch &patch, BYTE* patch_ptr, ULONGLONG patch_va)
{
	BYTE op = patch_ptr[0];
	if (op == OP_JMP || op == OP_CALL_DWORD) {
		return parseJmp(patch, patch_ptr, patch_va);
	}
	if (op == OP_SHORTJMP) {
		return parseShortJmp(patch, patch_ptr, patch_va);
	}
	if (op == OP_PUSH_DWORD) {
		return parsePushRet(patch, patch_ptr);
	}
	if (op == OP_JMP_VIA_ADDR_B1 && patch_ptr[1] == OP_JMP_VIA_ADDR_B2) {
		return parseJmpViaAddr(patch, patch_ptr, patch_va);
	}

	bool is_long = false;
	if (is64Modifier(op)) { // mov modifier
		if (isLongModifier(op)) {
			is_long = true;
		}
		op = patch_ptr[1];
		if (op == OP_JMP_VIA_ADDR_B1
			&& peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, 3)
			&& patch_ptr[2] == OP_JMP_VIA_ADDR_B2)
		{
			// the modifier does not change the meaning of this jump
			const size_t size = parseJmpViaAddr(patch, patch_ptr + 1, patch_va + 1);
			return size ? (size + 1) : 0;
		}
	}

	if (op >= 0xB8 && op <= 0xBF) { // is mov
		return parseMovJmp(patch, patch_ptr, is_long);
	}
	return 0;
}

size_t pesieve::PatchAnalyzer::_analyzeRelocated(PatchList::Patch &patch, BYTE* patch_ptr)
{
	const size_t fieldSize = (this->moduleData.is64bit()) ? sizeof(ULONGLONG) : sizeof(DWORD);

	// Find the relocated field containing the patch.
	// The patch may start in the middle of the field, if the lower bytes of both addresses are the same.
	std::set<DWORD>::const_iterator itr = this->relocs.upper_bound(patch.startRva);
	if (itr == this->relocs.begin()) {
		return 0;
	}
	--itr;
	const size_t diff = patch.startRva - (*itr);
	if (diff >= fieldSize || *itr < sectionRVA) {
		return 0;
	}
	if (lastHookEnd && *itr <= lastHookEnd) {
		// The field was overwritten by a hook, or directly follows it:
		// those are the remains of the overwritten instructions, usually filled with INT3 or NOPs
		return 0;
	}
	// This patch is a relocated field
	patch_ptr -= diff;
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, fieldSize)) {
		return 0;
	}
	ULONGLONG field = (this->moduleData.is64bit()) ? *((ULONGLONG*)patch_ptr) : *((DWORD*)patch_ptr);
	patch.setHookTarget(field, true, pesieve::HOOK_ADDR_REPLACEMENT);
	return fieldSize - diff;
}

size_t pesieve::PatchAnalyzer::analyzeOther(PatchList::Patch& patch)
{
	const ULONGLONG patch_va = moduleData.rvaToVa(patch.startRva);
	const size_t patch_offset = patch.startRva - sectionRVA;
	BYTE* patch_ptr = this->patchedCode + patch_offset;
	size_t size = patch.endRva - patch.startRva;

	if (size > 1) {
		bool isPadding = true;
		for (size_t i = 1; i < size; ++i) {
			if (patch_ptr[0] != patch_ptr[i]) {
				isPadding = false;
			}
		}
		if (isPadding) {
			patch.type = PATCH_PADDING;
			patch.paddingVal = patch_ptr[0];
		}
	}
	if (patch_ptr[0] == 0xCC) {
		if (size == 1 || patch.type == PATCH_PADDING) {
			patch.type = PATCH_BREAKPOINT;
		}
	}
	return size;
}

size_t pesieve::PatchAnalyzer::analyzeHook(PatchList::Patch &patch)
{
	const ULONGLONG patch_va = moduleData.rvaToVa(patch.startRva);
	const size_t patch_offset = patch.startRva - sectionRVA;
	BYTE* patch_ptr = this->patchedCode + patch_offset;

	size_t size = _analyzeRelocated(patch, patch_ptr);
	if (size) {
		return size;
	}
	const size_t kMinSize = 2; // the shortest hook: a short jump
	if (!peconv::validate_ptr(this->patchedCode, this->codeSize, patch_ptr, kMinSize)) {
		return 0;
	}
	size = _analyzeHook(patch, patch_ptr, patch_va);
	if (size == 0 && patch_offset > 0) {
		//it may happen that the address of an existing JMP/CALL was replaced
		//try to parse a byte before the patch...
		size = _analyzeHook(patch, patch_ptr -1, patch_va - 1);
		if (size > 0) {
			// subtract the added position:
			size--;
		}
	}
	if (size > 0) {
		lastHookEnd = patch.startRva + MASK_TO_DWORD(size);
	}
	return size;
}

