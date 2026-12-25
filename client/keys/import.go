package keys

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/input"
	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keys/eth/ethsecp256k1"
	"github.com/cosmos/cosmos-sdk/version"
)

const (
	flagSecp256k1PrivateKey = "secp256k1-private-key"
)

// ImportKeyCommand imports private keys from a keyfile.
func ImportKeyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import <name> <keyfile>",
		Short: "Import private keys into the local keybase",
		Long:  "Import a ASCII armored/Secp256k1 private key into the local keybase.",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}

			isSecp256k1, _ := cmd.Flags().GetBool(flagSecp256k1PrivateKey)

			if !isSecp256k1 {
				return importASCIIArmored(clientCtx, args)
			}

			return importSecp256k1(clientCtx, args)
		},
	}

	cmd.Flags().Bool(flagSecp256k1PrivateKey, false, "read a hex-encoded Secp256k1 private key from the file")

	return cmd
}

func importASCIIArmored(clientCtx client.Context, args []string) error {
	buf := bufio.NewReader(clientCtx.Input)

	bz, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}

	passphrase, err := input.GetPassword("Enter passphrase to decrypt your key:", buf)
	if err != nil {
		return err
	}

	return clientCtx.Keyring.ImportPrivKey(args[0], string(bz), passphrase)
}

func readHexKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// A legacy caller may have passed a private key instead of a path.
		return "", fmt.Errorf("cannot read private key file; provide a file path")
	}
	key := strings.TrimPrefix(strings.TrimSpace(string(data)), "0x")
	if len(key) != 64 {
		return "", fmt.Errorf("expected a 32-byte hex-encoded private key")
	}
	return key, nil
}

func importSecp256k1(clientCtx client.Context, args []string) error {
	keyName := args[0]
	key, err := readHexKeyFile(args[1])
	if err != nil {
		return err
	}
	keyBytes, err := hex.DecodeString(key)
	if err != nil {
		return err
	}
	var keyBytesArray [32]byte
	copy(keyBytesArray[:], keyBytes[:32])
	privKey := hd.EthSecp256k1.Generate()(keyBytesArray[:]).(*ethsecp256k1.PrivKey)

	_, err = clientCtx.Keyring.WriteLocalKey(keyName, privKey)
	if err != nil {
		return err
	}
	return nil
}

func ImportKeyHexCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import-hex <name> <keyfile>",
		Short: "Import private keys into the local keybase",
		Long:  fmt.Sprintf("Import a hex-encoded private key from a file into the local keybase.\nSupported key-types can be obtained with:\n%s list-key-types", version.AppName),
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			keyType, _ := cmd.Flags().GetString(flags.FlagKeyType)
			key, err := readHexKeyFile(args[1])
			if err != nil {
				return err
			}
			return clientCtx.Keyring.ImportPrivKeyHex(args[0], key, keyType)
		},
	}
	cmd.Flags().String(flags.FlagKeyType, string(hd.Secp256k1Type), "private key signing algorithm kind")
	return cmd
}
