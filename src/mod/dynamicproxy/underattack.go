package dynamicproxy

/*
	underattack.go

	Interstitial stránka pro režim "Under attack". Když má proxy endpoint
	zapnutý UnderAttack, místo cílového webu se návštěvníkovi zobrazí tahle
	stránka (HTTP 503).
*/

import (
	"html/template"
	"log"
	"net"
	"net/http"
	"strings"
)

const defaultUnderAttackMessage = "This site is currently under attack. Please be patient while we work to restore service."

var underAttackPageTemplate = template.Must(template.New("under-attack").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <meta name="robots" content="noindex">
    <meta name="color-scheme" content="dark">
    <meta name="theme-color" content="#09111f">
    <meta http-equiv="refresh" content="30">
    <title>Traffic protection | {{.Host}}</title>
    <style>
        :root {
            color-scheme: dark;
            font-family: Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background: #09111f;
            color: #e8eef8;
            font-synthesis: none;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            display: flex;
            min-height: 100vh;
            min-height: 100svh;
            align-items: center;
            justify-content: center;
            padding: 32px 20px;
            background:
                radial-gradient(ellipse at 50% 0%, rgba(35, 83, 126, .28), transparent 55%),
                linear-gradient(145deg, #0b1423 0%, #101b2c 55%, #0a1220 100%);
        }
        .layout { width: min(100%, 680px); }
        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            margin: 0 0 22px 4px;
            color: #f3f6fb;
            font-size: 15px;
            font-weight: 650;
            letter-spacing: .01em;
        }
        .brand-mark {
            display: grid;
            width: 38px;
            height: 38px;
            place-items: center;
            border: 1px solid rgba(147, 197, 253, .22);
            border-radius: 11px;
            background: rgba(59, 130, 246, .12);
            color: #93c5fd;
        }
        .brand-mark svg { width: 21px; height: 21px; }
        .brand b { color: #9dc8ff; font-weight: 750; }
        .brand-tag {
            margin-left: auto;
            color: #718198;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: .16em;
        }
        .card {
            position: relative;
            overflow: hidden;
            padding: clamp(28px, 6vw, 52px);
            border: 1px solid rgba(159, 180, 207, .17);
            border-radius: 20px;
            background: linear-gradient(145deg, rgba(23, 36, 54, .98), rgba(15, 25, 40, .98));
            box-shadow: 0 28px 80px rgba(0, 0, 0, .38), inset 0 1px 0 rgba(255, 255, 255, .035);
        }
        .card::before {
            position: absolute;
            top: 0;
            right: 0;
            left: 0;
            height: 2px;
            background: linear-gradient(90deg, transparent, #e6a14a, #ef6a62, transparent);
            content: "";
        }
        .status {
            display: inline-flex;
            align-items: center;
            gap: 9px;
            padding: 7px 11px;
            border: 1px solid rgba(248, 113, 113, .2);
            border-radius: 999px;
            background: rgba(127, 29, 29, .18);
            color: #ffb3ad;
            font-size: 11px;
            font-weight: 750;
            letter-spacing: .1em;
            text-transform: uppercase;
        }
        .status-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #fb756d;
            box-shadow: 0 0 12px rgba(251, 117, 109, .75);
        }
        h1 {
            margin: 25px 0 12px;
            color: #f4f7fc;
            font-size: clamp(28px, 5vw, 38px);
            font-weight: 650;
            letter-spacing: -.035em;
            line-height: 1.15;
        }
        .message {
            max-width: 560px;
            margin: 0;
            color: #b5c1d1;
            font-size: 16px;
            line-height: 1.75;
            overflow-wrap: anywhere;
            white-space: pre-wrap;
        }
        .target {
            display: flex;
            flex-direction: column;
            gap: 8px;
            margin-top: 32px;
            padding: 17px 19px;
            border: 1px solid rgba(159, 180, 207, .12);
            border-radius: 12px;
            background: rgba(5, 12, 22, .38);
        }
        .target-label {
            color: #718198;
            font-size: 10px;
            font-weight: 750;
            letter-spacing: .13em;
            text-transform: uppercase;
        }
        .host {
            color: #e5edf8;
            font-family: ui-monospace, "SFMono-Regular", Consolas, monospace;
            font-size: 14px;
            overflow-wrap: anywhere;
        }
        .retry {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            margin-top: 20px;
            color: #9aa9bd;
            font-size: 13px;
        }
        .retry strong { color: #e5edf8; font-variant-numeric: tabular-nums; }
        .retry button {
            padding: 8px 12px;
            border: 1px solid rgba(159, 180, 207, .2);
            border-radius: 8px;
            background: rgba(5, 12, 22, .38);
            color: #dce8f7;
            font: inherit;
            cursor: pointer;
        }
        .retry button:hover { border-color: rgba(147, 197, 253, .55); }
        .footer {
            display: flex;
            justify-content: space-between;
            gap: 16px;
            margin-top: 22px;
            color: #718198;
            font-size: 11px;
        }
        @media (max-width: 480px) {
            body { padding: 22px 14px; }
            .brand-tag { font-size: 9px; }
            .footer { flex-direction: column; gap: 5px; }
            .retry { align-items: flex-start; flex-direction: column; }
        }
    </style>
</head>
<body>
    <div class="layout">
        <header class="brand">
            <span class="brand-mark" aria-hidden="true">
                <svg viewBox="0 0 24 24" fill="none">
                    <path d="M12 2.8 19 5.6v5.5c0 4.7-2.8 8.4-7 10.1-4.2-1.7-7-5.4-7-10.1V5.6l7-2.8Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>
                    <path d="m9 12 2 2 4-4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
                </svg>
            </span>
            <span>Zoraxy <b>Enterprise</b></span>
            <span class="brand-tag">GATEWAY SECURITY</span>
        </header>
        <main class="card">
            <div class="status"><span class="status-dot"></span> Protection active</div>
            <h1>Service temporarily protected</h1>
            <p class="message">{{.Message}}</p>
            <div class="target">
                <span class="target-label">Protected domain</span>
                <strong class="host">{{.Host}}</strong>
            </div>
            <div class="retry" role="status" aria-live="polite">
                <span>Automatically checking again in <strong id="retryCountdown">30</strong> seconds.</span>
                <button type="button" onclick="window.location.reload()">Check now</button>
            </div>
        </main>
        <footer class="footer">
            <span>Security controls are active. Please try again later.</span>
            <span>Protected by Zoraxy Enterprise</span>
        </footer>
    </div>
    <script>
        (function() {
            var remaining = 30;
            var countdown = document.getElementById("retryCountdown");
            window.setInterval(function() {
                remaining = Math.max(remaining - 1, 0);
                countdown.textContent = String(remaining);
            }, 1000);
            window.setTimeout(function() {
                window.location.reload();
            }, 30000);
        })();
    </script>
</body>
</html>`))

func serveUnderAttackPage(w http.ResponseWriter, r *http.Request, endpoint *ProxyEndpoint) {
	host := r.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}

	message := defaultUnderAttackMessage
	if customMessage := strings.TrimSpace(endpoint.GetUnderAttackMessage()); customMessage != "" {
		message = customMessage
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "30")
	w.WriteHeader(http.StatusServiceUnavailable)
	if err := underAttackPageTemplate.Execute(w, struct {
		Host    string
		Message string
	}{Host: host, Message: message}); err != nil {
		log.Printf("Unable to render under-attack page: %v", err)
	}
}
