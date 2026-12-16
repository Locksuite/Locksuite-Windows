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
    internal static TimeSpan PerIpConnectTimeout { get; set; } = TimeSpan.FromSeconds(5);
    internal static Func<IPAddress, int, CancellationToken, ValueTask<Stream>>? ConnectTcpOverride { get; set; }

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

        IReadOnlyList<IPAddress> ips;
        if (dnsResolver != null)
        {
            ips = await dnsResolver.ResolveUpstreamIpsAsync(host, ct);
            if (ips.Count == 0)
            {
                // No caer a System.Net.Dns.GetHostAddressesAsync cuando hay DnsResolver:
                // vía NRPT consultaría al propio resolutor local y contaminaría LearningManager.
                throw new HttpRequestException($"No se pudo resolver el host de {hostLabel} '{host}' vía DNS upstream.");
            }
        }
        else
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
            ct.ThrowIfCancellationRequested();

            if (DnsResolver.IsPrivateOrSpecialIp(rawIp))
            {
                continue;
            }

            try
            {
                using var perIpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                perIpCts.CancelAfter(PerIpConnectTimeout);

                if (ConnectTcpOverride != null)
                {
                    return await ConnectTcpOverride(rawIp, context.DnsEndPoint.Port, perIpCts.Token).ConfigureAwait(false);
                }

                return await ConnectTcpSocketAsync(rawIp, context.DnsEndPoint.Port, perIpCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }
        }

        throw new HttpRequestException($"No se pudo conectar a ningún endpoint público válido para '{host}'.", lastEx);
    }

    private static async ValueTask<Stream> ConnectTcpSocketAsync(IPAddress rawIp, int port, CancellationToken perIpToken)
    {
        Socket? socket = null;
        try
        {
            socket = new Socket(rawIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };
            await socket.ConnectAsync(new IPEndPoint(rawIp, port), perIpToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            try { socket?.Dispose(); } catch { }
            throw;
        }
    }
}
