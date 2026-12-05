//go:build amd64 && gc && !purego

#include "textflag.h"

// CPUID leaf 1 ECX bit 1 is PCLMULQDQ. Only SSE2 (baseline on amd64)
// instructions are used in addition to that explicitly checked feature.
TEXT ·gf128CLMULAvailable(SB), NOSPLIT, $0-1
	MOVL $1, AX
	CPUID
	SHRL $1, CX
	ANDL $1, CX
	MOVB CX, ret+0(FP)
	RET

// Schoolbook multiplication: four carryless 64x64 products, with the two
// cross terms XORed into the middle limbs of the 256-bit result.
TEXT ·gf128Product(SB), NOSPLIT, $0-32
	MOVQ a+0(FP), AX
	MOVQ b+8(FP), BX
	MOVOU (AX), X0
	MOVOU (BX), X1
	MOVOU X0, X2
	PCLMULQDQ $0x00, X1, X2
	MOVOU X0, X3
	PCLMULQDQ $0x11, X1, X3
	MOVOU X0, X4
	PCLMULQDQ $0x01, X1, X4
	PCLMULQDQ $0x10, X1, X0
	PXOR X0, X4
	MOVOU X4, X5
	PSLLDQ $8, X4
	PSRLDQ $8, X5
	PXOR X4, X2
	PXOR X5, X3
	MOVQ low+16(FP), AX
	MOVQ high+24(FP), BX
	MOVOU X2, (AX)
	MOVOU X3, (BX)
	RET
