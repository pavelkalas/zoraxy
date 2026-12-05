package main

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	defaultDDoSMaxRequests          = 1200
	defaultDDoSWindowSeconds        = 60
	defaultDDoSBlockDurationSeconds = 600
	maxDDoSMaxRequests              = 1000000
	maxDDoSWindowSeconds            = 3600
	maxDDoSBlockDurationSeconds     = 604800
)

var (
	ntfyTopicPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ntfyHTTPClient        = &http.Client{Timeout: 5 * time.Second}
	ddosProtectionManager = newDDoSProtectionManager()
)

type ddosProtectionSettings struct {
	enabled              bool
	maxRequests          int
	windowSeconds        int
	blockDurationSeconds int
	notifyNtfy           bool
	ntfyTopic            string
}

type ddosSecondBucket struct {
	second int64
	count  int
}

type ddosRequestWindow struct {
	buckets       []ddosSecondBucket
	currentSecond int64
	total         int
	initialized   bool
	windowSeconds int
}

func (w *ddosRequestWindow) Exceeded(maxRequests, windowSeconds int, now time.Time) bool {
	if windowSeconds < 1 {
		windowSeconds = defaultDDoSWindowSeconds
	}
	if w.windowSeconds != windowSeconds {
		w.Reset()
		w.windowSeconds = windowSeconds
		w.buckets = make([]ddosSecondBucket, windowSeconds)
	}

	second := now.Unix()
	if !w.initialized {
		w.currentSecond = second
		w.initialized = true
	} else if second < w.currentSecond {
		second = w.currentSecond
	}

	elapsed := second - w.currentSecond
	if elapsed >= int64(windowSeconds) {
		for i := range w.buckets {
			w.buckets[i] = ddosSecondBucket{}
		}
		w.total = 0
	} else if elapsed > 0 {
		for nextSecond := w.currentSecond + 1; nextSecond <= second; nextSecond++ {
			index := int(nextSecond % int64(windowSeconds))
			bucket := &w.buckets[index]
			if bucket.second != nextSecond {
				w.total -= bucket.count
				*bucket = ddosSecondBucket{second: nextSecond}
			}
		}
	}
	w.currentSecond = second

	index := int(second % int64(windowSeconds))
	bucket := &w.buckets[index]
	if bucket.second != second {
		w.total -= bucket.count
		*bucket = ddosSecondBucket{second: second}
	}
	bucket.count++
	w.total++
	return w.total > maxRequests
}

func (w *ddosRequestWindow) Reset() {
	w.buckets = nil
	w.currentSecond = 0
	w.total = 0
	w.initialized = false
	w.windowSeconds = 0
}

type ddosProtectionState struct {
	mu              sync.Mutex
	window          ddosRequestWindow
	timer           *time.Timer
	autoUnderAttack bool
	generation      uint64
}

type ddosProtectionManagerType struct {
	mu     sync.Mutex
	states map[string]*ddosProtectionState
}

func HandleProxyDDoSSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	domain, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "proxy domain is required")
		return
	}
	if !requireDomainAccess(w, r, domain) {
		return
	}
	endpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
		utils.SendErrorResponse(w, "HTTP proxy rule not found")
		return
	}

	enabled, err := utils.PostBool(r, "enabled")
	if err != nil {
		utils.SendErrorResponse(w, "invalid DDoS protection enabled value")
		return
	}
	maxRequests, err := utils.PostInt(r, "maxRequests")
	if err != nil || maxRequests < 1 || maxRequests > maxDDoSMaxRequests {
		utils.SendErrorResponse(w, fmt.Sprintf("maximum requests must be between 1 and %d", maxDDoSMaxRequests))
		return
	}
	windowSeconds, err := utils.PostInt(r, "windowSeconds")
	if err != nil || windowSeconds < 1 || windowSeconds > maxDDoSWindowSeconds {
		utils.SendErrorResponse(w, fmt.Sprintf("detection window must be between 1 and %d seconds", maxDDoSWindowSeconds))
		return
	}
	blockDurationSeconds, err := utils.PostInt(r, "blockDurationSeconds")
	if err != nil || blockDurationSeconds < 0 || blockDurationSeconds > maxDDoSBlockDurationSeconds {
		utils.SendErrorResponse(w, fmt.Sprintf("automatic unblock delay must be between 0 and %d seconds", maxDDoSBlockDurationSeconds))
		return
	}
	notifyNtfy, err := utils.PostBool(r, "notifyNtfy")
	if err != nil {
		utils.SendErrorResponse(w, "invalid ntfy notification value")
		return
	}
	ntfyTopic := strings.TrimSpace(r.FormValue("ntfyTopic"))
	if notifyNtfy && ntfyTopic == "" {
		utils.SendErrorResponse(w, "ntfy.sh topic is required when notifications are enabled")
		return
	}
	if ntfyTopic != "" && !validNtfyTopic(ntfyTopic) {
		utils.SendErrorResponse(w, "ntfy.sh topic may only contain letters, numbers, underscores, and hyphens")
		return
	}

	settings := ddosProtectionSettings{
		enabled:              enabled,
		maxRequests:          maxRequests,
		windowSeconds:        windowSeconds,
		blockDurationSeconds: blockDurationSeconds,
		notifyNtfy:           notifyNtfy,
		ntfyTopic:            ntfyTopic,
	}
	if err := ddosProtectionManager.UpdateSettings(endpoint, settings); err != nil {
		utils.SendErrorResponse(w, "failed to save DDoS protection settings: "+err.Error())
		return
	}
	utils.SendOK(w)
}

func newDDoSProtectionManager() *ddosProtectionManagerType {
	return &ddosProtectionManagerType{states: make(map[string]*ddosProtectionState)}
}

func (m *ddosProtectionManagerType) stateFor(domain string) *ddosProtectionState {
	key := strings.ToLower(strings.TrimSpace(domain))
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.states[key]
	if state == nil {
		state = &ddosProtectionState{}
		m.states[key] = state
	}
	return state
}

func (m *ddosProtectionManagerType) ResumeAutoUnblock(endpoint *dynamicproxy.ProxyEndpoint) {
	if endpoint == nil || !endpoint.IsUnderAttack() {
		return
	}
	settings := endpoint.GetDDoSProtectionSettings()
	if settings.BlockedUntil == 0 {
		return
	}

	state := m.stateFor(endpoint.RootOrMatchingDomain)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.timer != nil {
		state.timer.Stop()
	}
	state.autoUnderAttack = true
	state.generation++
	generation := state.generation
	delay := time.Until(time.Unix(settings.BlockedUntil, 0))
	if delay < 0 {
		delay = 0
	}
	state.timer = time.AfterFunc(delay, func() {
		m.autoUnblock(endpoint.RootOrMatchingDomain, generation)
	})
}

func (m *ddosProtectionManagerType) RemoveDomain(domain string) {
	key := strings.ToLower(strings.TrimSpace(domain))
	m.mu.Lock()
	state := m.states[key]
	delete(m.states, key)
	m.mu.Unlock()
	if state == nil {
		return
	}
	state.mu.Lock()
	if state.timer != nil {
		state.timer.Stop()
		state.timer = nil
	}
	state.autoUnderAttack = false
	state.generation++
	state.mu.Unlock()
}

func (m *ddosProtectionManagerType) RecordRequest(endpoint *dynamicproxy.ProxyEndpoint) bool {
	if endpoint == nil {
		return false
	}
	settings := endpoint.GetDDoSProtectionSettings()
	if !settings.Enabled {
		return false
	}

	state := m.stateFor(endpoint.RootOrMatchingDomain)
	state.mu.Lock()
	settings = endpoint.GetDDoSProtectionSettings()
	if !settings.Enabled || endpoint.IsUnderAttack() {
		state.mu.Unlock()
		return false
	}

	maxRequests := settings.MaxRequests
	if !settings.Configured || maxRequests <= 0 {
		maxRequests = defaultDDoSMaxRequests
	}
	windowSeconds := settings.WindowSeconds
	if !settings.Configured || windowSeconds <= 0 {
		windowSeconds = defaultDDoSWindowSeconds
	}
	if !state.window.Exceeded(maxRequests, windowSeconds, time.Now()) {
		state.mu.Unlock()
		return false
	}

	endpoint.SetUnderAttack(true)
	state.autoUnderAttack = true
	state.generation++
	generation := state.generation
	if state.timer != nil {
		state.timer.Stop()
		state.timer = nil
	}
	blockDurationSeconds := settings.BlockDurationSeconds
	if !settings.Configured {
		blockDurationSeconds = defaultDDoSBlockDurationSeconds
	}
	if blockDurationSeconds > 0 {
		settings.BlockedUntil = time.Now().Add(time.Duration(blockDurationSeconds) * time.Second).Unix()
		state.timer = time.AfterFunc(time.Duration(blockDurationSeconds)*time.Second, func() {
			m.autoUnblock(endpoint.RootOrMatchingDomain, generation)
		})
	} else {
		settings.BlockedUntil = 0
	}
	endpoint.SetDDoSProtectionSettings(settings)

	saveErr := SaveReverseProxyConfig(endpoint)
	notify := settings.NotifyNtfy && validNtfyTopic(settings.NtfyTopic)
	notificationSettings := ddosProtectionSettings{
		maxRequests:   maxRequests,
		windowSeconds: windowSeconds,
		ntfyTopic:     settings.NtfyTopic,
	}
	state.mu.Unlock()

	logDDoSProtection("Automatic protection activated for "+endpoint.RootOrMatchingDomain, saveErr)
	if notify {
		go sendDDoSNotification(endpoint.RootOrMatchingDomain, notificationSettings, blockDurationSeconds)
	}
	return true
}

func (m *ddosProtectionManagerType) UpdateSettings(endpoint *dynamicproxy.ProxyEndpoint, settings ddosProtectionSettings) error {
	state := m.stateFor(endpoint.RootOrMatchingDomain)
	state.mu.Lock()
	defer state.mu.Unlock()

	old := endpoint.GetDDoSProtectionSettings()
	blockedUntil := int64(0)
	if state.autoUnderAttack && settings.blockDurationSeconds > 0 {
		blockedUntil = time.Now().Add(time.Duration(settings.blockDurationSeconds) * time.Second).Unix()
	}
	endpoint.SetDDoSProtectionSettings(dynamicproxy.DDoSProtectionSettings{
		Enabled:              settings.enabled,
		Configured:           true,
		MaxRequests:          settings.maxRequests,
		WindowSeconds:        settings.windowSeconds,
		BlockDurationSeconds: settings.blockDurationSeconds,
		BlockedUntil:         blockedUntil,
		NotifyNtfy:           settings.notifyNtfy,
		NtfyTopic:            settings.ntfyTopic,
	})

	if err := SaveReverseProxyConfig(endpoint); err != nil {
		endpoint.SetDDoSProtectionSettings(old)
		return err
	}

	state.window.Reset()
	if state.autoUnderAttack {
		if state.timer != nil {
			state.timer.Stop()
			state.timer = nil
		}
		state.generation++
		if settings.blockDurationSeconds > 0 {
			generation := state.generation
			state.timer = time.AfterFunc(time.Duration(settings.blockDurationSeconds)*time.Second, func() {
				m.autoUnblock(endpoint.RootOrMatchingDomain, generation)
			})
		} else {
			state.autoUnderAttack = false
		}
	}
	return nil
}

func (m *ddosProtectionManagerType) SetManualUnderAttack(endpoint *dynamicproxy.ProxyEndpoint, enabled bool, message string) error {
	if !enabled {
		message = ""
	}
	state := m.stateFor(endpoint.RootOrMatchingDomain)
	state.mu.Lock()
	defer state.mu.Unlock()

	previous := endpoint.IsUnderAttack()
	previousMessage := endpoint.GetUnderAttackMessage()
	previousSettings := endpoint.GetDDoSProtectionSettings()
	endpoint.SetUnderAttackWithMessage(enabled, message)
	previousSettings.BlockedUntil = 0
	endpoint.SetDDoSProtectionSettings(previousSettings)
	if err := SaveReverseProxyConfig(endpoint); err != nil {
		endpoint.SetUnderAttackWithMessage(previous, previousMessage)
		endpoint.SetDDoSProtectionSettings(previousSettings)
		return err
	}
	if state.timer != nil {
		state.timer.Stop()
		state.timer = nil
	}
	state.autoUnderAttack = false
	state.generation++
	state.window.Reset()
	return nil
}

func (m *ddosProtectionManagerType) autoUnblock(domain string, generation uint64) {
	state := m.stateFor(domain)
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.autoUnderAttack || state.generation != generation {
		return
	}

	if dynamicProxyRouter == nil {
		state.autoUnderAttack = false
		state.timer = nil
		logDDoSProtection("Unable to automatically unblock "+domain+": proxy router is unavailable", nil)
		return
	}
	endpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		state.autoUnderAttack = false
		state.timer = nil
		logDDoSProtection("Unable to automatically unblock "+domain, err)
		return
	}

	endpoint.SetUnderAttack(false)
	settings := endpoint.GetDDoSProtectionSettings()
	settings.BlockedUntil = 0
	endpoint.SetDDoSProtectionSettings(settings)
	err = SaveReverseProxyConfig(endpoint)
	if err != nil {
		endpoint.SetUnderAttack(true)
		settings.BlockedUntil = time.Now().Add(time.Minute).Unix()
		endpoint.SetDDoSProtectionSettings(settings)
		state.timer = time.AfterFunc(time.Minute, func() {
			m.autoUnblock(domain, generation)
		})
		logDDoSProtection("Automatic unblock failed for "+domain+"; retrying in one minute", err)
		return
	}
	state.autoUnderAttack = false
	state.timer = nil
	state.window.Reset()
	logDDoSProtection("Automatic protection expired for "+domain, nil)
}

func validNtfyTopic(topic string) bool {
	return ntfyTopicPattern.MatchString(topic)
}

func sendDDoSNotification(domain string, settings ddosProtectionSettings, blockDurationSeconds int) {
	if !validNtfyTopic(settings.ntfyTopic) {
		logDDoSProtection("Cannot send DDoS notification: invalid ntfy.sh topic", nil)
		return
	}

	duration := "Manual unblock required."
	if blockDurationSeconds > 0 {
		duration = fmt.Sprintf("Automatic unblock in %s.", time.Duration(blockDurationSeconds)*time.Second)
	}
	message := fmt.Sprintf(
		"Automatic DDoS protection activated for %s.\nThreshold: more than %d requests in %d seconds.\n%s",
		domain, settings.maxRequests, settings.windowSeconds, duration,
	)
	target := "https://ntfy.sh/" + url.PathEscape(settings.ntfyTopic)
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(message))
	if err != nil {
		logDDoSProtection("Unable to create ntfy.sh DDoS notification", err)
		return
	}
	request.Header.Set("Title", "DDoS protection activated")
	request.Header.Set("Priority", "high")
	request.Header.Set("Tags", "warning,shield")

	response, err := ntfyHTTPClient.Do(request)
	if err != nil {
		logDDoSProtection("Unable to send ntfy.sh DDoS notification", err)
		return
	}
	response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		logDDoSProtection("ntfy.sh rejected the DDoS notification with status "+response.Status, nil)
	}
}

func logDDoSProtection(message string, err error) {
	if SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("ddos-protection", message, err)
		return
	}
	if err != nil {
		fmt.Printf("[ddos-protection] %s: %v\n", message, err)
		return
	}
	fmt.Println("[ddos-protection] " + message)
}
