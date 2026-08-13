package main

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "github.com/lib/pq"
)

const StorageDir = "./server_data"

var db *sql.DB

type RegisterRequest struct {
	Username      string `json:"username"`
	SignPubKey    []byte `json:"sign_pub_key"`
	EncryptPubKey []byte `json:"encrypt_pub_key"`
}

type KeyResponse struct {
	SignPubKey    []byte `json:"sign_pub_key"`
	EncryptPubKey []byte `json:"encrypt_pub_key"`
}

type InboxItem struct {
	FileID    string    `json:"file_id"`
	Sender    string    `json:"sender"`
	CreatedAt time.Time `json:"created_at"`
}

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL environment variable is not set.")
	}

	var err error
	db, err = sql.Open("postgres", dbURL)
	if err != nil {
		log.Fatal("Failed to open DB connection:", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatal("Failed to ping database:", err)
	}
	fmt.Println("[+] Connected to PostgreSQL Database")

	if err := os.MkdirAll(StorageDir, 0755); err != nil {
		log.Fatal("Failed to create storage directory:", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", handleRegister)
	mux.HandleFunc("GET /keys/{username}", handleGetKeys)
	mux.HandleFunc("POST /upload/{fileID}", handleUpload)
	mux.HandleFunc("GET /download/{fileID}", handleDownload)
	mux.HandleFunc("GET /inbox", handleInbox) // NEW: Pending Inbox

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	fmt.Printf("[+] VaultMesh Relay Server listening on port %s\n", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}

func authenticateRequest(r *http.Request, action string) (string, []byte, error) {
	username := r.Header.Get("X-VaultMesh-User")
	timestamp := r.Header.Get("X-VaultMesh-Timestamp")
	signatureHex := r.Header.Get("X-VaultMesh-Signature")

	if username == "" || timestamp == "" || signatureHex == "" {
		return "", nil, fmt.Errorf("missing authentication headers")
	}

	var userID string
	var signPub []byte
	err := db.QueryRow(`
		SELECT u.id, p.sign_pub_key 
		FROM users u 
		JOIN public_keys p ON u.id = p.user_id 
		WHERE u.username = $1 
		LIMIT 1`, username).Scan(&userID, &signPub)

	if err != nil {
		return "", nil, fmt.Errorf("user not registered")
	}

	msg := fmt.Sprintf("%s:%s:%s", action, username, timestamp)

	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return "", nil, fmt.Errorf("invalid signature format")
	}

	if !ed25519.Verify(ed25519.PublicKey(signPub), []byte(msg), signature) {
		return "", nil, fmt.Errorf("cryptographic signature verification failed")
	}

	return userID, signPub, nil
}

func handleRegister(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	var userID string
	err := db.QueryRow(
		"INSERT INTO users (username) VALUES ($1) ON CONFLICT (username) DO NOTHING RETURNING id",
		req.Username,
	).Scan(&userID)

	if err == sql.ErrNoRows {
		http.Error(w, "Username already exists", http.StatusConflict)
		return
	} else if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	_, err = db.Exec(
		"INSERT INTO public_keys (user_id, device_name, sign_pub_key, encrypt_pub_key) VALUES ($1, $2, $3, $4)",
		userID, "default_cli", req.SignPubKey, req.EncryptPubKey,
	)
	if err != nil {
		http.Error(w, "Failed to save keys", http.StatusInternalServerError)
		return
	}

	fmt.Printf("[+] Registered new user: %s\n", req.Username)
	w.WriteHeader(http.StatusCreated)
}

func handleGetKeys(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")

	var resp KeyResponse
	err := db.QueryRow(`
		SELECT p.sign_pub_key, p.encrypt_pub_key 
		FROM public_keys p 
		JOIN users u ON p.user_id = u.id 
		WHERE u.username = $1 
		LIMIT 1
	`, username).Scan(&resp.SignPubKey, &resp.EncryptPubKey)

	if err == sql.ErrNoRows {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("fileID")
	recipientName := r.URL.Query().Get("recipient")
	senderID, _, err := authenticateRequest(r, "upload:"+fileID)
	if err != nil {
		http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	var recipientID string
	err = db.QueryRow("SELECT id FROM users WHERE username = $1", recipientName).Scan(&recipientID)
	if err != nil {
		http.Error(w, "Recipient user not found", http.StatusBadRequest)
		return
	}

	filePath := filepath.Join(StorageDir, fileID+".vault")
	outFile, err := os.Create(filePath)
	if err != nil {
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	defer outFile.Close()

	writtenBytes, err := io.Copy(outFile, r.Body)
	if err != nil {
		http.Error(w, "Upload failed", http.StatusInternalServerError)
		return
	}

	_, err = db.Exec("INSERT INTO files (id, sender_id, file_size_bytes) VALUES ($1, $2, $3)", fileID, senderID, writtenBytes)
	if err != nil {
		http.Error(w, "Failed to register file in database", http.StatusInternalServerError)
		return
	}

	_, err = db.Exec("INSERT INTO file_recipients (file_id, recipient_id) VALUES ($1, $2)", fileID, recipientID)
	if err != nil {
		http.Error(w, "Failed to assign recipient", http.StatusInternalServerError)
		return
	}

	fmt.Printf("[+] Authenticated Upload: %s sent %s to %s\n", senderID, fileID, recipientName)
	w.WriteHeader(http.StatusCreated)
}

func handleInbox(w http.ResponseWriter, r *http.Request) {
	userID, _, err := authenticateRequest(r, "inbox")
	if err != nil {
		http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	rows, err := db.Query(`
		SELECT f.id, u.username, f.created_at
		FROM files f
		JOIN file_recipients fr ON f.id = fr.file_id
		JOIN users u ON f.sender_id = u.id
		WHERE fr.recipient_id = $1`, userID)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var inbox []InboxItem
	for rows.Next() {
		var item InboxItem
		if err := rows.Scan(&item.FileID, &item.Sender, &item.CreatedAt); err == nil {
			inbox = append(inbox, item)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(inbox)
}

func handleDownload(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("fileID")

	userID, _, err := authenticateRequest(r, "download:"+fileID)
	if err != nil {
		http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM file_recipients WHERE file_id = $1 AND recipient_id = $2", fileID, userID).Scan(&count)
	if err != nil || count == 0 {
		http.Error(w, "Access Denied: You are not the authorized recipient", http.StatusForbidden)
		return
	}

	filePath := filepath.Join(StorageDir, fileID+".vault")
	file, err := os.Open(filePath)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	defer func() {
		os.Remove(filePath)
		db.Exec("DELETE FROM files WHERE id = $1", fileID)
		fmt.Printf("[+] Burned file and metadata for: %s\n", fileID)
	}()
	defer file.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, file)
}
