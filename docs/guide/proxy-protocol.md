# PROXY Protocol

开启 PROXY Protocol 可在转发链路中透传客户端真实源 IP 与端口，支持 **v1（文本）** 与 **v2（二进制，推荐）**：

- **发送端（Send）**：入口或出口在转发 TCP 连接前附加 PROXY v1/v2 头（要求后端服务已显式启用 PROXY Protocol 监听，如 Nginx `listen ... proxy_protocol;`）。
- **接收端（Receive）**：当 JustForward 位于上游负载均衡/反代之后时，开启接收解析真实源 IP 并可继续向下游透传。
- 仅适用于 TCP 流量；后端未开启 PROXY Protocol 时切勿启用发送，否则将导致协议握手失败。
