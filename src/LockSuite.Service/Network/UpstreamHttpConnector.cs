using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Service.Dns;

namespace LockSuite.Service.Network;

/// <summary>
/// Conector TCP saliente compartido para servicios internos (<c>UpdateManager</c>, <c>FeedbackManager</c>).
/// Resuelve los hosts permitidos vía <see cref="DnsResolver.ResolveUpstreamIpsAsync"/> (sin abrirlos en la
/// lista blanca del usuario) y descarta IPs privadas o especiales (anti-SSRF).
/// </summary>
internal static class UpstreamHttpConnector
{
    public static async ValueTask<Stream> ConnectAsync(
        SocketsHttpConnectionContext context,
        Func<string, bool> isAllowedHost,
        DnsResolver? dnsResolver,
        string hostLabel,
        CancellationToken ct)
    {
        string host = context.DnsEndPoint.Host;
        if (!isAllowedHost(host))
        {
            throw new HttpRequestException($"Host de {hostLabel} no permitido: {host}");
        }

        IReadOnlyList<IPAddress> ips = Array.Empty<IPAddress>();
        if (dnsResolver != null)
        {
            ips = await dnsResolver.ResolveUpstreamIpsAsync(host, ct);
        }

        if (ips.Count == 0)
        {
            try
            {
                ips = await System.Net.Dns.GetHostAddressesAsync(host, ct);
            }
            catch (Exception ex)
            {
                throw new HttpRequestException($"No se pudo resolver el host de {hostLabel} '{host}'.", ex);
            }
        }

        Exception? lastEx = null;
        foreach (var rawIp in ips)
        {
            if (DnsResolver.IsPrivateOrSpecialIp(rawIp))
            {
                continue;
            }

            Socket? socket = null;
            try
            {
                socket = new Socket(rawIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };
                await socket.ConnectAsync(new IPEndPoint(rawIp, context.DnsEndPoint.Port), ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex)
            {
                lastEx = ex;
                try { socket?.Dispose(); } catch { }
            }
        }

        throw new HttpRequestException($"No se pudo conectar a ningún endpoint público válido para '{host}'.", lastEx);
    }
}
