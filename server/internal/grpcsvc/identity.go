package grpcsvc

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/collectoridentity"
	"openxdr/server/pb"
)

// 身份绑定：权限是凭证自身的属性，同 SSH principal 的思路。
//
// CN 为 "host:<hostname>" 的客户端证书只能以该主机 agent 的身份行事——
// 注册、上报、认领指令流都会核对；"sensor:<hostname>" 是该主机上流量探针的身份，
// 只能以这个主机名注册、上报抓包状态与会话。两种证书互不通用：探针证书进不了 agent 通道，
// agent 证书进不了探针通道，失陷的网关拿探针证书下发不了指令、也冒充不了 agent。
// mTLS 拒绝旧版通用证书，在线签发的证书还须与当前登记的指纹一致。

const (
	kindHost   = "host"
	kindSensor = "sensor"
)

// certIdentity 取 mTLS 客户端证书的绑定用途与主机名；未启用 TLS 或通用证书返回空。
func certIdentity(ctx context.Context) (kind, host string) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return "", ""
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return "", ""
	}
	cn := tlsInfo.State.VerifiedChains[0][0].Subject.CommonName
	for _, k := range []string{kindHost, kindSensor} {
		if h, ok := strings.CutPrefix(cn, k+":"); ok && h != "" {
			return k, h
		}
	}
	return "", ""
}

// certHostname 证书绑定的 agent 主机名；探针证书、通用证书与明文连接视为未绑定。
func certHostname(ctx context.Context) (string, bool) {
	kind, host := certIdentity(ctx)
	return host, kind == kindHost
}

// sensorHostname 证书绑定的探针主机名。
func sensorHostname(ctx context.Context) (string, bool) {
	kind, host := certIdentity(ctx)
	return host, kind == kindSensor
}

// checkService 证书用途与所调服务对得上：绑定证书只能进自己那条通道。
func checkService(ctx context.Context, fullMethod string) error {
	kind, _ := certIdentity(ctx)
	if p, ok := peer.FromContext(ctx); ok && p.AuthInfo != nil && kind == "" {
		return status.Error(codes.PermissionDenied, "必须使用 host: 或 sensor: 主机绑定证书")
	}
	switch {
	case kind == kindSensor && strings.HasPrefix(fullMethod, "/"+pb.AgentService_ServiceDesc.ServiceName+"/"):
		return status.Error(codes.PermissionDenied, "流量探针证书不能访问 agent 通道")
	case kind == kindHost && strings.HasPrefix(fullMethod, "/"+pb.SensorService_ServiceDesc.ServiceName+"/"):
		return status.Error(codes.PermissionDenied, "agent 证书不能访问流量探针通道")
	}
	return nil
}

// Interceptors 在所有 RPC 之前核对证书用途，放在 handler 之外，新加的 RPC 不会漏检；
// 同时开启 HTTP/2 PING 保活，穿过四层负载均衡空闲超时并及时收回失联对端的半开指令通道。
func Interceptors(clients ...*ent.Client) []grpc.ServerOption {
	check := func(ctx context.Context, method string) error {
		if err := checkService(ctx, method); err != nil {
			return err
		}
		kind, host := certIdentity(ctx)
		if kind == "" || len(clients) == 0 || clients[0] == nil {
			return nil
		}
		p, _ := peer.FromContext(ctx)
		tlsInfo := p.AuthInfo.(credentials.TLSInfo)
		if err := collectoridentity.Check(ctx, clients[0], kind, host, tlsInfo.State.VerifiedChains[0][0]); err != nil {
			return status.Error(codes.PermissionDenied, err.Error())
		}
		return nil
	}
	return []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    60 * time.Second,
			Timeout: 20 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             15 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if err := check(ctx, info.FullMethod); err != nil {
				return nil, err
			}
			return handler(ctx, req)
		}),
		grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			if err := check(ss.Context(), info.FullMethod); err != nil {
				return err
			}
			return handler(srv, &identityStream{ServerStream: ss, check: func() error { return check(ss.Context(), info.FullMethod) }})
		}),
	}
}

// 每次接收遥测与下发指令前重查，不能让重签前建立的长连接保留旧权限。
type identityStream struct {
	grpc.ServerStream
	check func() error
}

func (s *identityStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	return s.check()
}
func (s *identityStream) SendMsg(m any) error {
	if err := s.check(); err != nil {
		return err
	}
	return s.ServerStream.SendMsg(m)
}

// verifyAgentID 校验声称的 agent_id 属于证书绑定的主机，并统一拒绝已下线资产。
func (s *Server) verifyAgentID(ctx context.Context, claimed uuid.UUID) error {
	if host, bound := certHostname(ctx); bound {
		a, err := s.DB.Asset.Query().Where(asset.HostnameEQ(host)).First(ctx)
		if err != nil {
			return status.Error(codes.PermissionDenied, "agent_id 与证书绑定的主机不符")
		}
		if a.RetiredAt != nil {
			return status.Error(codes.PermissionDenied, "主机已下线，需用接入令牌重新接入")
		}
		if a.AgentID == nil || *a.AgentID != claimed {
			return status.Error(codes.PermissionDenied, "agent_id 与证书绑定的主机不符")
		}
		return nil
	}
	if s.DB == nil {
		return nil
	}
	a, err := s.DB.Asset.Query().Where(asset.AgentIDEQ(claimed)).First(ctx)
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		if ctxErr := rpcContextError(ctx, err); ctxErr != nil {
			return ctxErr
		}
		return status.Error(codes.Internal, "资产核对失败")
	}
	if a.RetiredAt != nil {
		return status.Error(codes.PermissionDenied, "主机已下线，需用接入令牌重新接入")
	}
	return nil
}
