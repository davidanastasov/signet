package tpm

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Facts is how the TPM is set up, as anyone who can open it may read it.
type Facts struct {
	Manufacturer    string
	FirmwareVersion uint64
	SpecRevision    uint32 // the spec version times 100, such as 159 for 1.59
	OwnerAuthSet    bool
	LockoutAuthSet  bool
	DisableClear    bool
	InLockout       bool
	PlatformEnabled bool
	Lockout         Lockout
	LockoutInterval uint32 // seconds until the TPM forgives one failure
	LockoutRecovery uint32 // seconds the lockout password is barred after a wrong try
	Missing         []string
}

// needed are the commands Signet sends.
var needed = []struct {
	cc   tpm2.TPMCC
	name string
}{
	{tpm2.TPMCCCreatePrimary, "CreatePrimary"},
	{tpm2.TPMCCCreate, "Create"},
	{tpm2.TPMCCLoad, "Load"},
	{tpm2.TPMCCFlushContext, "FlushContext"},
	{tpm2.TPMCCStartAuthSession, "StartAuthSession"},
	{tpm2.TPMCCPolicySecret, "PolicySecret"},
	{tpm2.TPMCCPolicyAuthValue, "PolicyAuthValue"},
	{tpm2.TPMCCPolicyCommandCode, "PolicyCommandCode"},
	{tpm2.TPMCCPolicyNV, "PolicyNV"},
	{tpm2.TPMCCPolicyOR, "PolicyOR"},
	{tpm2.TPMCCSign, "Sign"},
	{tpm2.TPMCCUnseal, "Unseal"},
	{tpm2.TPMCCObjectChangeAuth, "ObjectChangeAuth"},
	{tpm2.TPMCCDuplicate, "Duplicate"},
	{tpm2.TPMCCImport, "Import"},
	{tpm2.TPMCCNVDefineSpace, "NV_DefineSpace"},
	{tpm2.TPMCCNVUndefineSpace, "NV_UndefineSpace"},
	{tpm2.TPMCCNVIncrement, "NV_Increment"},
	{tpm2.TPMCCNVRead, "NV_Read"},
	{tpm2.TPMCCNVReadPublic, "NV_ReadPublic"},
}

// Facts reads the TPM's setup. Like Lockout, it needs no authorization and
// changes nothing.
func (t *TPM) Facts() (f Facts, err error) {
	err = t.withConn(func(conn transport.TPM) error {
		fixed, err := properties(conn, tpm2.TPMPTRevision, tpm2.TPMPTFirmwareVersion2)
		if err != nil {
			return err
		}
		f.SpecRevision = fixed[tpm2.TPMPTRevision]
		f.Manufacturer = strings.TrimRight(string(binary.BigEndian.AppendUint32(nil, fixed[tpm2.TPMPTManufacturer])), "\x00 ")
		f.FirmwareVersion = uint64(fixed[tpm2.TPMPTFirmwareVersion1])<<32 | uint64(fixed[tpm2.TPMPTFirmwareVersion2])

		vars, err := properties(conn, tpm2.TPMPTPermanent, tpm2.TPMPTLockoutRecovery)
		if err != nil {
			return err
		}
		// Bits of TPMA_PERMANENT and TPMA_STARTUP_CLEAR (spec part 2, 8.6 and 8.7).
		perm := vars[tpm2.TPMPTPermanent]
		f.OwnerAuthSet = perm&(1<<0) != 0
		f.LockoutAuthSet = perm&(1<<2) != 0
		f.DisableClear = perm&(1<<8) != 0
		f.InLockout = perm&(1<<9) != 0
		f.PlatformEnabled = vars[tpm2.TPMPTStartupClear]&(1<<0) != 0
		f.Lockout = Lockout{Failed: vars[tpm2.TPMPTLockoutCounter], Max: vars[tpm2.TPMPTMaxAuthFail]}
		f.LockoutInterval = vars[tpm2.TPMPTLockoutInterval]
		f.LockoutRecovery = vars[tpm2.TPMPTLockoutRecovery]

		f.Missing, err = missingCommands(conn)
		return err
	})
	return f, err
}

// properties reads the TPM properties from first to last.
func properties(conn transport.TPM, first, last tpm2.TPMPT) (map[tpm2.TPMPT]uint32, error) {
	out := map[tpm2.TPMPT]uint32{}
	for next := first; next <= last; {
		rsp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapTPMProperties,
			Property:      uint32(next),
			PropertyCount: uint32(last - next + 1),
		}.Execute(conn)
		if err != nil {
			return nil, fmt.Errorf("read TPM properties: %w", err)
		}
		props, err := rsp.CapabilityData.Data.TPMProperties()
		if err != nil {
			return nil, err
		}
		if len(props.TPMProperty) == 0 {
			break
		}
		for _, p := range props.TPMProperty {
			out[p.Property] = p.Value
			next = p.Property + 1
		}
		if !rsp.MoreData {
			break
		}
	}
	return out, nil
}

// missingCommands names the needed commands the TPM does not implement.
func missingCommands(conn transport.TPM) ([]string, error) {
	have := map[tpm2.TPMCC]bool{}
	for next := uint32(tpm2.TPMCCNVUndefineSpaceSpecial); ; { // the lowest command code
		rsp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapCommands,
			Property:      next,
			PropertyCount: 256,
		}.Execute(conn)
		if err != nil {
			return nil, fmt.Errorf("read TPM commands: %w", err)
		}
		cmds, err := rsp.CapabilityData.Data.Command()
		if err != nil {
			return nil, err
		}
		for _, c := range cmds.CommandAttributes {
			have[tpm2.TPMCC(c.CommandIndex)] = true
			next = uint32(c.CommandIndex) + 1
		}
		if !rsp.MoreData || len(cmds.CommandAttributes) == 0 {
			break
		}
	}
	var missing []string
	for _, n := range needed {
		if !have[n.cc] {
			missing = append(missing, n.name)
		}
	}
	return missing, nil
}
