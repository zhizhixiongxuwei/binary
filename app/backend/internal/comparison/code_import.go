package comparison

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"binaryscan.local/backend/internal/storage"
)

var ErrCodeInput = errors.New("unsupported or malformed code comparison input")

var (
	mnemonicPattern     = regexp.MustCompile(`^[a-z][a-z0-9.]{0,23}$`)
	addressPattern      = regexp.MustCompile(`^(?:[A-Za-z_.$][A-Za-z0-9_.$]*:)?(?:0x)?[0-9A-Fa-f]{4,16}:?$`)
	hexPattern          = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	labelPattern        = regexp.MustCompile(`^[A-Za-z_.$][A-Za-z0-9_.$@?]{0,127}$`)
	architecturePattern = regexp.MustCompile(`^[a-z0-9_:.+-]{1,80}$`)
)

const commonOpcodes = " adc add adr adrp and asr b bl blr br bx call cbnz cbz cmn cmp cmov cmove cmovne " +
	"dec div endbr32 endbr64 eor fadd fdiv fld fmul fstp fsub hlt idiv imul inc int ja jae jb jbe jc je jg " +
	"jge jl jle jmp jne jnc jno jnp jns jo jp js ldp ldr ldrb ldrh lea leave lsl lsr mov movabs movaps " +
	"movd movdqa movdqu movk movl movn movq movsb movsd movsxd movw movz movsx movzx mul neg nop not or " +
	"orr pop push rep repe repne ret rev rol ror sar sbc setae sete setne shl shr stp str strb strh sub svc " +
	"syscall sysenter tbz tbnz test trap tst ud2 vaddps vzeroupper xchg xor "

func ParseCodeImport(tool, format, architecture, content string) (CodeProfile, error) {
	if (tool != "ida" && tool != "ghidra") || len(content) == 0 ||
		len(content) > MaxCodeImportBytes || !utf8.ValidString(content) {
		return CodeProfile{}, ErrCodeInput
	}
	switch format {
	case "profile":
		if architecture != "" {
			return CodeProfile{}, ErrCodeInput
		}
		profile, err := storage.ParseNativeProfile([]byte(content))
		if err != nil {
			return CodeProfile{}, ErrCodeInput
		}
		return FromNativeProfile(profile, tool, "")
	case "text":
		architecture = normalizeArchitecture(architecture)
		if architecture != "" && !architecturePattern.MatchString(architecture) {
			return CodeProfile{}, ErrCodeInput
		}
		return parseDisassembly(tool, architecture, content)
	default:
		return CodeProfile{}, ErrCodeInput
	}
}

func parseDisassembly(tool, architecture, content string) (CodeProfile, error) {
	profile := CodeProfile{Tool: tool, Architecture: architecture}
	function := CodeFunction{Name: "片段"}
	total := 0
	for line := range strings.SplitSeq(strings.TrimPrefix(content, "\ufeff"), "\n") {
		line = strings.TrimSpace(strings.SplitN(strings.SplitN(line, ";", 2)[0], "//", 2)[0])
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		address := ""
		if addressPattern.MatchString(fields[0]) {
			address = strings.TrimSuffix(fields[0], ":")
			fields = fields[1:]
		}
		for address != "" && len(fields) > 1 && isMachineCode(fields[0]) {
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		label := strings.TrimSuffix(fields[0], ":")
		idaDeclaration := len(fields) >= 2 && strings.EqualFold(fields[1], "proc")
		ghidraDeclaration := len(fields) == 1 && strings.HasPrefix(strings.ToUpper(label), "FUN_")
		if (idaDeclaration || ghidraDeclaration) && labelPattern.MatchString(label) {
			if len(function.Instructions) > 0 {
				profile.Functions = append(profile.Functions, function)
			}
			if len(profile.Functions) >= MaxCodeFunctions {
				profile.Partial = true
				return profile, nil
			}
			function = CodeFunction{Name: label, Entry: address}
			continue
		}
		if strings.HasSuffix(fields[0], ":") || len(fields) >= 2 && strings.EqualFold(fields[1], "endp") {
			continue
		}
		mnemonic := normalizeMnemonic(fields[0])
		if mnemonic == "" || isListingDirective(mnemonic) {
			continue
		}
		if address == "" && !strings.Contains(commonOpcodes, " "+mnemonic+" ") && !strings.HasPrefix(mnemonic, "b.") {
			continue
		}
		if function.Entry == "" {
			function.Entry = address
		}
		if len(function.Instructions) >= 4096 {
			function.Partial = true
			profile.Partial = true
			continue
		}
		function.Instructions = append(function.Instructions, mnemonic)
		total++
		if total >= maxCodeInstructions {
			profile.Partial = true
			break
		}
	}
	if len(function.Instructions) > 0 {
		profile.Functions = append(profile.Functions, function)
	}
	if total < minCodeInstructions {
		return CodeProfile{}, ErrCodeTooShort
	}
	return profile, nil
}

func isMachineCode(token string) bool {
	// Bytes are usually pairs; a longer grouped encoding must include a digit
	// so x87 mnemonics such as FADD are preserved.
	if len(token) < 2 || len(token) > 16 || len(token)%2 != 0 || !hexPattern.MatchString(token) {
		return false
	}
	return len(token) == 2 || strings.ContainsAny(token, "0123456789")
}

func isListingDirective(mnemonic string) bool {
	switch mnemonic {
	case "db", "dw", "dd", "dq", "align", "unicode", "ascii", "proc", "endp", "extrn", "assume", "public", "undefined":
		return true
	default:
		return false
	}
}
