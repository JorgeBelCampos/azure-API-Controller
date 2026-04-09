package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "github.com/microsoft/go-mssqldb"
)

// Utils
func getenv(k, d string) string { v := os.Getenv(k); if v == "" { return d }; return v }
func mustenv(k string) string   { v := os.Getenv(k); if v == "" { log.Fatalf("missing %s", k) }; return v }

// SQL bootstrap
func ensureTable(db *sql.DB) {
	_, _ = db.Exec(`IF NOT EXISTS(SELECT * FROM sysobjects WHERE name='CommandAudit' AND xtype='U')
	  CREATE TABLE dbo.CommandAudit (
	    Id INT IDENTITY PRIMARY KEY,
	    UtcTime DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
	    UserId NVARCHAR(128) NULL,
	    Command NVARCHAR(4000) NOT NULL,
	    Result NVARCHAR(4000) NULL
	  );`)
}

// ======= AUTH (JWT modo lab) =======
type Claims struct {
	User string `json:"user"`
	jwt.RegisteredClaims
}

func signJWT(secret, user string, ttl time.Duration) (string, error) {
	claims := Claims{
		User: user,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString([]byte(secret))
}

func parseJWT(secret, tokenStr string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		return []byte(secret), nil
	})
	if err != nil {
		return nil, err
	}
	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		return claims, nil
	}
	return nil, fmt.Errorf("invalid token")
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if h == "" {
		return ""
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

// authHybrid:
//   - Acepta usuario autenticado por Easy Auth (Entra ID)
//   - O acepta JWT local emitido por /auth/login
func authHybrid(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {

		// 1) ¿Easy Auth ya autenticó con Entra ID?
		// Easy Auth mete info de usuario en X-MS-CLIENT-PRINCIPAL si el token de Entra ID es válido.
		if p := r.Header.Get("X-MS-CLIENT-PRINCIPAL"); p != "" {
			// (opcional) podríamos decodificarlo para saber quién es.
			// no es obligatorio para autorizar el paso, basta con que exista.
			next.ServeHTTP(w, r)
			return
		}

		// 2) ¿JWT local?
		tok := bearerToken(r)
		if tok == "" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		if _, err := parseJWT(secret, tok); err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}
}

// helper opcional por si quieres loguear el user de Easy Auth
func currentEasyAuthUser(r *http.Request) string {
	raw := r.Header.Get("X-MS-CLIENT-PRINCIPAL")
	if raw == "" {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return ""
	}
	var principal struct {
		UserID      string `json:"userId"`
		UserDetails string `json:"userDetails"`
		IdentityProvider string `json:"identityProvider"`
	}
	_ = json.Unmarshal(decoded, &principal)
	if principal.UserDetails != "" {
		return principal.UserDetails
	}
	return principal.UserID
}

// ======= RESPUESTAS en memoria (lab) =======
type Response struct {
	CmdID      string         `json:"commandId"`
	ReceivedAt time.Time      `json:"receivedAt"`
	Payload    map[string]any `json:"payload"`
}

var (
	respMu   sync.RWMutex
	respList []Response            // ring buffer de últimas respuestas
	respIdx  = map[string]Response // por commandId
	respCap  = 500                 // últimas 500
)

func addResponse(r Response) {
	respMu.Lock()
	defer respMu.Unlock()
	respIdx[r.CmdID] = r
	respList = append(respList, r)
	if len(respList) > respCap {
		respList = respList[len(respList)-respCap:]
	}
}

func main() {
	// --- Config (env) ---
	port := getenv("PORT", "8080")

	// Azure resources
	sbConn := mustenv("SB_CONN")
	sbQueue := getenv("SB_QUEUE", "cmd-queue")           // comandos -> los envía la API
	sbRespQueue := getenv("SB_RESP_QUEUE", "resp-queue") // respuestas -> las consume la API
	stoConn := mustenv("STORAGE_CONN")
	telem := getenv("TELEM_CONTAINER", "telemetry")

	// SQL (opcional)
	sqlServer := os.Getenv("SQL_SERVER")
	sqlDB := os.Getenv("SQL_DB")
	sqlUser := os.Getenv("SQL_USER")
	sqlPass := os.Getenv("SQL_PASS")

	// Auth (lab)
	jwtSecret := mustenv("JWT_SECRET")

	// (tu bloque de usuarios lab deja de depender de LAB_USER / LAB_PASS y usa el mapa)
	users := map[string]string{
		"demo":  "demo123",
		"jorge": "passSegura123",
		"ana":   "clave456",
	}

	// --- Azure clients ---
	sbClient, err := azservicebus.NewClientFromConnectionString(sbConn, nil)
	if err != nil {
		log.Fatalf("servicebus client: %v", err)
	}

	// Sender a cmd-queue
	sender, err := sbClient.NewSender(sbQueue, nil)
	if err != nil {
		log.Fatalf("servicebus sender: %v", err)
	}
	defer sender.Close(context.Background())

	// Receiver de resp-queue (para recoger respuestas del agente)
	receiver, err := sbClient.NewReceiverForQueue(sbRespQueue, nil)
	if err != nil {
		log.Fatalf("servicebus receiver(responses): %v", err)
	}

	// Consumidor de respuestas en goroutine
	go func() {
		ctx := context.Background()
		log.Printf("response-consumer: listening on %s", sbRespQueue)
		for {
			msgs, err := receiver.ReceiveMessages(ctx, 10, nil)
			if err != nil {
				log.Printf("response-consumer: receive err: %v", err)
				time.Sleep(time.Second)
				continue
			}
			for _, m := range msgs {
				cmdID := ""
				if m.CorrelationID != nil {
					cmdID = *m.CorrelationID
				}
				if cmdID == "" {
					if v, ok := m.ApplicationProperties["commandId"].(string); ok {
						cmdID = v
					}
				}
				var payload map[string]any
				if err := json.Unmarshal(m.Body, &payload); err != nil {
					payload = map[string]any{"raw": string(m.Body)}
				}
				addResponse(Response{
					CmdID:      cmdID,
					ReceivedAt: time.Now().UTC(),
					Payload:    payload,
				})
				_ = receiver.CompleteMessage(ctx, m, nil)
			}
		}
	}()

	// Blob Storage
	blobClient, err := azblob.NewClientFromConnectionString(stoConn, nil)
	if err != nil {
		log.Fatalf("blob client: %v", err)
	}

	// SQL (opcional)
	var db *sql.DB
	if sqlServer != "" && sqlDB != "" && sqlUser != "" && sqlPass != "" {
		conn := fmt.Sprintf("sqlserver://%s:%s@%s:1433?database=%s&encrypt=true", sqlUser, sqlPass, sqlServer, sqlDB)
		db, err = sql.Open("sqlserver", conn)
		if err != nil {
			log.Printf("sql open warn: %v", err)
		} else {
			ensureTable(db)
			defer db.Close()
		}
	}

	// --- Handlers ---

	// health (público)
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})

	// /auth/login (modo lab)
	http.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		pass, ok := users[body.User]
		if !ok || pass != body.Pass {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		token, err := signJWT(jwtSecret, body.User, 8*time.Hour)
		if err != nil {
			http.Error(w, "sign error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"token": token})
	})

	// POST /command (protegido) -> encola comando (con commandId) y audita en SQL
	http.HandleFunc("/command", authHybrid(jwtSecret, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var cmd map[string]any
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Generar commandId y añadir al payload
		cmdID := uuid.NewString()
		cmd["commandId"] = cmdID
		b, _ := json.Marshal(cmd)

		// Enviar a Service Bus con CorrelationID = commandId
		msg := &azservicebus.Message{Body: b}
		cid := cmdID
		msg.CorrelationID = &cid

		if _, err := sender.SendMessage(context.Background(), msg, nil); err != nil {
			http.Error(w, "servicebus: "+err.Error(), http.StatusInternalServerError)
			return
		}

		if db != nil {
			userField := fmt.Sprint(cmd["user"])
			_, _ = db.Exec(
				`INSERT INTO dbo.CommandAudit(UserId, Command) VALUES(@p1,@p2)`,
				userField, string(b),
			)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"status":    "enqueued",
			"commandId": cmdID,
		})
	}))

	// GET /telemetry/latest?n=5 (protegido) -> lista blobs recientes (preview)
	http.HandleFunc("/telemetry/latest", authHybrid(jwtSecret, func(w http.ResponseWriter, r *http.Request) {
		n := 5
		if v := r.URL.Query().Get("n"); v != "" {
			_, _ = fmt.Sscanf(v, "%d", &n)
		}

		type item struct {
			Name string
			Last time.Time
		}
		var items []item

		pager := blobClient.NewListBlobsFlatPager(telem, nil)
		for pager.More() {
			page, err := pager.NextPage(context.Background())
			if err != nil {
				break
			}
			for _, b := range page.Segment.BlobItems {
				if b.Properties.LastModified != nil && b.Name != nil {
					items = append(items, item{*b.Name, *b.Properties.LastModified})
				}
			}
			if len(items) > 2000 {
				break
			}
		}
		sort.Slice(items, func(i, j int) bool { return items[i].Last.After(items[j].Last) })
		if n > len(items) {
			n = len(items)
		}

		out := []map[string]any{}
		for _, it := range items[:n] {
			resp, err := blobClient.DownloadStream(context.Background(), telem, it.Name, nil)
			if err != nil {
				continue
			}
			defer resp.Body.Close()
			buf := make([]byte, 2048)
			nr, _ := resp.Body.Read(buf)
			out = append(out, map[string]any{
				"blob":    it.Name,
				"last":    it.Last,
				"preview": string(buf[:nr]),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))

	// GET /responses/latest?n=10 (protegido) -> respuestas recientes (pull)
	http.HandleFunc("/responses/latest", authHybrid(jwtSecret, func(w http.ResponseWriter, r *http.Request) {
		n := 10
		if v := r.URL.Query().Get("n"); v != "" {
			_, _ = fmt.Sscanf(v, "%d", &n)
		}
		respMu.RLock()
		if n > len(respList) {
			n = len(respList)
		}
		out := make([]Response, n)
		copy(out, respList[len(respList)-n:])
		respMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))

	// GET /responses/stream (protegido) -> SSE básico (emite el último cada 2s)
	http.HandleFunc("/responses/stream", authHybrid(jwtSecret, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		var lastSent string
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				respMu.RLock()
				var last *Response
				if n := len(respList); n > 0 {
					last = &respList[n-1]
				}
				respMu.RUnlock()
				if last != nil && last.CmdID != lastSent {
					b, _ := json.Marshal(last)
					fmt.Fprintf(w, "data: %s\n\n", b)
					flusher.Flush()
					lastSent = last.CmdID
				}
			}
		}
	}))

	log.Printf("listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
