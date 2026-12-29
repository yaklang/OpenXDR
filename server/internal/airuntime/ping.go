package airuntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// TestConnection 使用 Solaris 原生三协议校验目标推理端点与模型连通性（供控制台「测试连接」按钮使用）。
// 支持 chat-completions、openai-responses 与 anthropic-messages；不落库、退出即清理临时目录。
func TestConnection(ctx context.Context, cfg Config, model string) (string, error) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "", errors.New("没有填写模型")
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return "", errors.New("没有填写推理服务地址")
	}
	dir, err := os.MkdirTemp("", "openxdr-ai-ping-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)

	// 仅保留目标模型与主端点，避免测试时静默切换到备用服务掩盖主配置错误。
	testCfg := Config{
		BaseURL:               cfg.BaseURL,
		Protocol:              NormalizeProtocol(cfg.Protocol),
		APIKey:                cfg.APIKey,
		Headers:               cfg.Headers,
		Model:                 model,
		ContextWindow:         cfg.ContextWindow,
		MaxOutputTokens:       cfg.MaxOutputTokens,
		RequestTimeoutSeconds: cfg.RequestTimeoutSeconds,
	}
	rt, err := New(Options{
		DataDir: dir,
		Config:  func(context.Context) Config { return testCfg },
		ModelRetry: &solarisagent.ModelRetryOptions{
			MaxAttempts: new(uint32(1)),
		},
	})
	if err != nil {
		return "", err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = rt.Close(cctx)
	}()

	srv, cat, err := rt.ensureServer(ctx, nil)
	if err != nil {
		return "", err
	}
	modelKey := CatalogKey(PrimaryProviderID, model)
	sess, err := srv.CreateSession(ctx, solarisagent.CreateSessionOptions{
		SessionID:       "ping",
		ProfileID:       DefaultProfileID,
		Model:           modelKey,
		HasModel:        true,
		MaxOutputTokens: solarisagent.Set(cat.ClampMaxOutputTokens(modelKey, 64)),
	})
	if err != nil {
		return "", err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = sess.Close(cctx)
	}()

	ws, err := sess.Watch(ctx, BackgroundWatchOptions(solarisagent.RootConversationID))
	if err != nil {
		return "", err
	}
	defer ws.Close()

	if _, err := sess.Submit(ctx, solarisagent.RootConversationID, "只回复 OK"); err != nil {
		return "", err
	}

	for ev, wErr := range ws.Events(ctx) {
		if wErr != nil {
			return "", wErr
		}
		switch strField(ev, "type") {
		case solarisagent.WatchEventTypeTurnCompleted:
			reply := ""
			if s, ok := ev["output"].(string); ok {
				reply = strings.TrimSpace(s)
			}
			if reply == "" {
				if resp, err := sess.Conversation(solarisagent.RootConversationID); err == nil {
					if m, err := resp.Response(); err == nil {
						reply = strings.TrimSpace(strField(m, "text"))
					}
				}
			}
			return reply, nil
		case solarisagent.WatchEventTypeTurnFailed:
			code := strField(ev, "code")
			details, _ := ev["details"].(map[string]any)
			info := ClassifyTurnFailure(code, details)
			return "", fmt.Errorf("%s", info.Error())
		case solarisagent.WatchEventTypeTurnCancelled:
			return "", context.Canceled
		}
	}
	return "", errors.New("模型连接提前中断")
}
