package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var ServerURL = "https://vaultmesh-server-production.up.railway.app"

func init() {
	if customURL := os.Getenv("VAULTMESH_SERVER"); customURL != "" {
		ServerURL = customURL
	}
}

const (
	ColorReset  = "\033[0m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorCyan   = "\033[36m"
)

func printInfo(msg string) {
	fmt.Printf("%s[*]%s %s\n", ColorCyan, ColorReset, msg)
}

func printSuccess(msg string) {
	fmt.Printf("%s[+]%s %s\n", ColorGreen, ColorReset, msg)
}

func printError(msg string, err error) {
	if err != nil {
		fmt.Printf("%s[-]%s %s: %v\n", ColorRed, ColorReset, msg, err)
	} else {
		fmt.Printf("%s[-]%s %s\n", ColorRed, ColorReset, msg)
	}
}

type User struct {
	Name        string
	SignPriv    ed25519.PrivateKey
	SignPub     ed25519.PublicKey
	EncryptPriv *ecdh.PrivateKey
	EncryptPub  *ecdh.PublicKey
}

type InboxItem struct {
	FileID    string    `json:"file_id"`
	Sender    string    `json:"sender"`
	CreatedAt time.Time `json:"created_at"`
}

func GenerateUser(name string) (*User, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	encryptPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &User{name, priv, pub, encryptPriv, encryptPriv.PublicKey()}, nil
}

func secureRandomBytes(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

func generatePackageID() string {
	b := secureRandomBytes(8)
	return "pkg_" + hex.EncodeToString(b)
}

func promptPassword(prompt string) (string, error) {
	fmt.Printf("%s%s%s", ColorYellow, prompt, ColorReset)
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	if err != nil {
		return "", err
	}
	return string(bytePassword), nil
}

type BarReader struct {
	reader io.Reader
	bar    *progressbar.ProgressBar
}

func (br *BarReader) Read(p []byte) (int, error) {
	n, err := br.reader.Read(p)
	br.bar.Add(n)
	return n, err
}

func addAuthHeaders(req *http.Request, user *User, action string) {
	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	msg := fmt.Sprintf("%s:%s:%s", action, user.Name, timestamp)
	sig := ed25519.Sign(user.SignPriv, []byte(msg))

	req.Header.Set("X-VaultMesh-User", user.Name)
	req.Header.Set("X-VaultMesh-Timestamp", timestamp)
	req.Header.Set("X-VaultMesh-Signature", hex.EncodeToString(sig))
}

func RegisterUserOnServer(user *User) error {
	payload := map[string]interface{}{
		"username":        user.Name,
		"sign_pub_key":    user.SignPub,
		"encrypt_pub_key": user.EncryptPub.Bytes(),
	}

	jsonData, _ := json.Marshal(payload)
	resp, err := http.Post(ServerURL+"/register", "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		return fmt.Errorf("username '%s' is already taken", user.Name)
	}
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("server rejected registration (status %d)", resp.StatusCode)
	}
	return nil
}

func FetchRecipientKey(username string) (*ecdh.PublicKey, error) {
	resp, err := http.Get(ServerURL + "/keys/" + username)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("user '%s' not found on the network", username)
	}

	var data struct {
		EncryptPubKey []byte `json:"encrypt_pub_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}

	return ecdh.X25519().NewPublicKey(data.EncryptPubKey)
}

func UploadToServer(user *User, recipient string, vaultPath string, fileID string) error {
	file, err := os.Open(vaultPath)
	if err != nil {
		return err
	}
	defer file.Close()

	info, _ := file.Stat()

	bar := progressbar.DefaultBytes(info.Size(), "Uploading")
	barReader := &BarReader{reader: file, bar: bar}

	url := fmt.Sprintf("%s/upload/%s?recipient=%s", ServerURL, fileID, recipient)
	req, err := http.NewRequest("POST", url, barReader)
	if err != nil {
		return err
	}

	addAuthHeaders(req, user, "upload:"+fileID)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("upload failed: %s", string(bodyBytes))
	}

	fmt.Println()
	return nil
}

func DownloadFromServer(user *User, fileID string, savePath string) error {
	req, err := http.NewRequest("GET", ServerURL+"/download/"+fileID, nil)
	if err != nil {
		return err
	}

	addAuthHeaders(req, user, "download:"+fileID)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("download failed: %s", string(bodyBytes))
	}

	outFile, err := os.Create(savePath)
	if err != nil {
		return err
	}
	defer outFile.Close()

	bar := progressbar.DefaultBytes(resp.ContentLength, "Downloading")
	_, err = io.Copy(io.MultiWriter(outFile, bar), resp.Body)

	fmt.Println()
	return err
}

func FetchInbox(user *User) ([]InboxItem, error) {
	req, err := http.NewRequest("GET", ServerURL+"/inbox", nil)
	if err != nil {
		return nil, err
	}

	addAuthHeaders(req, user, "inbox")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch inbox")
	}

	var inbox []InboxItem
	if err := json.NewDecoder(resp.Body).Decode(&inbox); err != nil {
		return nil, err
	}
	return inbox, nil
}

var rootCmd = &cobra.Command{
	Use:   "vaultmesh",
	Short: "VaultMesh is a zero-knowledge encrypted file exchange.",
	Long:  `A fast, secure, end-to-end encrypted file sharing CLI built in Go.`,
}

var initCmd = &cobra.Command{
	Use:   "init [username]",
	Short: "Generate keys and register on the network",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		username := args[0]
		homeDir, _ := os.UserHomeDir()
		if _, err := os.Stat(filepath.Join(homeDir, ".vaultmesh", "identity.vault")); err == nil {
			printError("identity.vault already exists! Delete it manually to start over.", nil)
			os.Exit(1)
		}

		pass1, _ := promptPassword("Enter a strong password to protect your private keys: ")
		pass2, _ := promptPassword("Confirm password: ")
		if pass1 != pass2 {
			printError("Passwords do not match.", nil)
			os.Exit(1)
		}

		user, err := GenerateUser(username)
		if err != nil {
			printError("Failed to generate keys", err)
			os.Exit(1)
		}

		if err := SaveIdentity(user, pass1); err != nil {
			printError("Failed to save keyring", err)
			os.Exit(1)
		}

		printInfo("Registering on the network...")
		if err := RegisterUserOnServer(user); err != nil {
			printError("Network error", err)
			os.Remove(filepath.Join(homeDir, ".vaultmesh", "identity.vault"))
			os.Exit(1)
		}

		printSuccess(fmt.Sprintf("Registered successfully as: %s", username))
	},
}

var inboxCmd = &cobra.Command{
	Use:   "inbox",
	Short: "Check pending files waiting for you",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		password, _ := promptPassword("Enter VaultMesh password: ")
		user, err := LoadIdentity(password)
		if err != nil {
			printError("Authentication failed", err)
			os.Exit(1)
		}

		items, err := FetchInbox(user)
		if err != nil {
			printError("Failed to fetch inbox", err)
			os.Exit(1)
		}

		if len(items) == 0 {
			printSuccess("Your inbox is empty!")
			return
		}

		fmt.Printf("\n%s[+] Pending Packages for %s:%s\n", ColorGreen, user.Name, ColorReset)
		fmt.Println("---------------------------------------------------------")
		for _, item := range items {
			fmt.Printf("Package ID: %s%s%s | From: %s | Date: %s\n",
				ColorCyan, item.FileID, ColorReset, item.Sender, item.CreatedAt.Format("2006-01-02 15:04"))
		}
		fmt.Println("---------------------------------------------------------")
		fmt.Println("Run: vaultmesh receive <package_id> to download and decrypt.")
	},
}

var sendCmd = &cobra.Command{
	Use:   "send [filepath] [recipient]",
	Short: "Encrypt and upload a file",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		filePath := args[0]
		recipient := args[1]

		password, _ := promptPassword("Enter VaultMesh password: ")
		user, err := LoadIdentity(password)
		if err != nil {
			printError("Authentication failed", err)
			os.Exit(1)
		}

		recipientKey, err := FetchRecipientKey(recipient)
		if err != nil {
			printError("Failed to fetch recipient key", err)
			os.Exit(1)
		}

		packageID := generatePackageID()
		vaultPath := packageID + ".vault"

		printInfo("Encrypting file locally...")
		err = EncryptFileToDiskStreams(user, recipientKey, filePath, vaultPath)
		if err != nil {
			printError("Encryption failed", err)
			os.Exit(1)
		}

		printInfo("Uploading to relay server...")
		if err := UploadToServer(user, recipient, vaultPath, packageID); err != nil {
			printError("Upload failed", err)
			os.Remove(vaultPath)
			os.Exit(1)
		}

		os.Remove(vaultPath)
		fmt.Println()
		printSuccess("File dispatched securely.")
		fmt.Printf("Package ID: %s%s%s\n", ColorCyan, packageID, ColorReset)
	},
}

var receiveCmd = &cobra.Command{
	Use:   "receive [package_id]",
	Short: "Download and decrypt a file",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		packageID := args[0]

		password, _ := promptPassword("Enter VaultMesh password: ")
		user, err := LoadIdentity(password)
		if err != nil {
			printError("Authentication failed", err)
			os.Exit(1)
		}

		vaultPath := packageID + ".vault"

		printInfo("Downloading package...")
		if err := DownloadFromServer(user, packageID, vaultPath); err != nil {
			printError("Download failed", err)
			os.Exit(1)
		}

		printInfo("Decrypting file...")
		restoredPath, err := DecryptFileFromDiskStreams(user, vaultPath, ".")
		if err != nil {
			printError("Decryption failed", err)
			os.Remove(vaultPath)
			os.Exit(1)
		}

		os.Remove(vaultPath)
		printSuccess(fmt.Sprintf("File decrypted and saved to: %s", restoredPath))
	},
}

func main() {
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(inboxCmd)
	rootCmd.AddCommand(sendCmd)
	rootCmd.AddCommand(receiveCmd)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
