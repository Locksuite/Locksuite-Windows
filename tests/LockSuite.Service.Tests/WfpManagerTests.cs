using System;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class WfpManagerTests : IDisposable
{
    private readonly WfpManager _manager;

    public WfpManagerTests()
    {
        _manager = new WfpManager(NullLogger<WfpManager>.Instance, forceSimulation: true);
        _manager.Initialize(failClosed: false);
    }

    public void Dispose()
    {
        _manager.Dispose();
    }

    [Fact]
    public void Initialize_ActivatesEngineOrSimulation()
    {
        Assert.True(_manager.IsActive);
        Assert.True(_manager.IsSimulationMode);
    }

    [Fact]
    public void AllowIpTemporary_RegistersDynamicRule()
    {
        var ip = IPAddress.Parse("93.184.216.34");
        ulong filterId = _manager.AllowIpTemporary(ip, TimeSpan.FromSeconds(60));

        Assert.NotEqual(0ul, filterId);
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);

        // Llamar de nuevo con la misma IP actualiza el TTL sin duplicar la regla
        ulong sameFilterId = _manager.AllowIpTemporary(ip, TimeSpan.FromSeconds(120));
        Assert.Equal(filterId, sameFilterId);
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);
    }

    [Fact]
    public void RemoveDynamicRule_RemovesRuleSuccessfully()
    {
        var ip = IPAddress.Parse("1.1.1.1");
        ulong filterId = _manager.AllowIpTemporary(ip, TimeSpan.FromSeconds(60));
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);

        _manager.RemoveDynamicRule(filterId);
        Assert.Equal(0, _manager.ActiveDynamicRulesCount);
    }

    [Fact]
    public void Rollback_CleansAllRules()
    {
        _manager.AllowIpTemporary(IPAddress.Parse("8.8.8.8"), TimeSpan.FromSeconds(60));
        _manager.AllowIpTemporary(IPAddress.Parse("8.8.4.4"), TimeSpan.FromSeconds(60));
        Assert.Equal(2, _manager.ActiveDynamicRulesCount);

        _manager.Rollback();
        Assert.Equal(0, _manager.ActiveDynamicRulesCount);
        Assert.False(_manager.IsActive);
    }

    [Fact]
    public void NativeStructs_64BitLayoutMatchesWindowsSdk()
    {
        if (!Environment.Is64BitProcess) return;

        Assert.Equal(72, System.Runtime.InteropServices.Marshal.SizeOf<FWPM_SUBLAYER0>());
        Assert.Equal(200, System.Runtime.InteropServices.Marshal.SizeOf<FWPM_FILTER0>());
        Assert.Equal(72, System.Runtime.InteropServices.Marshal.SizeOf<FWPM_SESSION0>());
        Assert.Equal(40, System.Runtime.InteropServices.Marshal.SizeOf<FWPM_FILTER_CONDITION0>());
        Assert.Equal(16, System.Runtime.InteropServices.Marshal.SizeOf<FWP_CONDITION_VALUE0>());
        Assert.Equal(16, System.Runtime.InteropServices.Marshal.SizeOf<FWP_VALUE0>());
        Assert.Equal(16, System.Runtime.InteropServices.Marshal.SizeOf<FWP_BYTE_BLOB>());
        Assert.Equal(8, System.Runtime.InteropServices.Marshal.SizeOf<FWP_V4_ADDR_AND_MASK>());
        Assert.Equal(17, Marshal.SizeOf<FWP_V6_ADDR_AND_MASK>());
        Assert.Equal((IntPtr)0, Marshal.OffsetOf<FWP_V6_ADDR_AND_MASK>("addr"));
        Assert.Equal((IntPtr)16, Marshal.OffsetOf<FWP_V6_ADDR_AND_MASK>("prefixLength"));

        Assert.Equal(72, Marshal.SizeOf<FWPM_FILTER_ENUM_TEMPLATE0>());
        Assert.Equal((IntPtr)0, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("providerKey"));
        Assert.Equal((IntPtr)8, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("layerKey"));
        Assert.Equal((IntPtr)24, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("enumType"));
        Assert.Equal((IntPtr)28, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("flags"));
        Assert.Equal((IntPtr)32, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("providerContextTemplate"));
        Assert.Equal((IntPtr)40, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("numFilterConditions"));
        Assert.Equal((IntPtr)48, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("filterCondition"));
        Assert.Equal((IntPtr)56, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("actionMask"));
        Assert.Equal((IntPtr)64, Marshal.OffsetOf<FWPM_FILTER_ENUM_TEMPLATE0>("calloutKey"));

        // Offsets críticos de FWPM_FILTER0 para 64 bits
        Assert.Equal((IntPtr)16, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("displayData"));
        Assert.Equal((IntPtr)32, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("flags"));
        Assert.Equal((IntPtr)40, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("providerKey"));
        Assert.Equal((IntPtr)48, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("providerData"));
        Assert.Equal((IntPtr)64, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("layerKey"));
        Assert.Equal((IntPtr)80, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("subLayerKey"));
        Assert.Equal((IntPtr)96, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("weight"));
        Assert.Equal((IntPtr)112, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("numFilterConditions"));
        Assert.Equal((IntPtr)120, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("filterCondition"));
        Assert.Equal((IntPtr)128, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("action"));
        Assert.Equal((IntPtr)152, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("providerContextKey"));
        Assert.Equal((IntPtr)168, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("reserved"));
        Assert.Equal((IntPtr)176, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("filterId"));
        Assert.Equal((IntPtr)184, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_FILTER0>("effectiveWeight"));

        // Offsets de FWPM_SUBLAYER0
        Assert.Equal((IntPtr)40, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_SUBLAYER0>("providerKey"));
        Assert.Equal((IntPtr)48, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_SUBLAYER0>("providerData"));
        Assert.Equal((IntPtr)64, System.Runtime.InteropServices.Marshal.OffsetOf<FWPM_SUBLAYER0>("weight"));
    }

    [Fact]
    public void WfpConstants_MatchWindowsSdkCanonicalValues()
    {
        Assert.Equal(new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), WfpConstants.FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        Assert.Equal(new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"), WfpConstants.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        Assert.Equal(new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), WfpConstants.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        Assert.Equal(new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f"), WfpConstants.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
        Assert.Equal(new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045"), WfpConstants.FWPM_CONDITION_IP_REMOTE_ADDRESS);
        Assert.Equal(new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b"), WfpConstants.FWPM_CONDITION_IP_LOCAL_PORT);
        Assert.Equal(new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b"), WfpConstants.FWPM_CONDITION_IP_REMOTE_PORT);
        Assert.Equal(new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"), WfpConstants.FWPM_CONDITION_IP_PROTOCOL);
        Assert.Equal(new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971"), WfpConstants.FWPM_CONDITION_ALE_APP_ID);
        Assert.Equal(new Guid("af043a0a-b34d-4f86-979c-c90371af6e66"), WfpConstants.FWPM_CONDITION_ALE_USER_ID);
        Assert.Equal(new Guid("632ce23b-5167-435c-86d7-e903684aa80c"), WfpConstants.FWPM_CONDITION_FLAGS);

        Assert.Equal(11u, WfpConstants.FWP_BYTE_ARRAY16_TYPE);
        Assert.Equal(12u, WfpConstants.FWP_BYTE_BLOB_TYPE);
        Assert.Equal(14u, WfpConstants.FWP_SECURITY_DESCRIPTOR_TYPE);
        Assert.Equal(0x100u, WfpConstants.FWP_V4_ADDR_MASK);
        Assert.Equal(0x101u, WfpConstants.FWP_V6_ADDR_MASK);
        Assert.Equal(0x00000001u, WfpConstants.FWP_ACTRL_MATCH_FILTER);
        Assert.Equal(6u, WfpConstants.FWP_MATCH_FLAGS_ALL_SET);
        Assert.Equal(10u, WfpConstants.RPC_C_AUTHN_WINNT);
        Assert.Equal(0xFFFFFFFFu, WfpConstants.RPC_C_AUTHN_DEFAULT);
        Assert.Equal(0x80320009u, WfpConstants.FWP_E_ALREADY_EXISTS);
        Assert.Equal(0x8032000Cu, WfpConstants.FWP_E_WRONG_SESSION);
        Assert.Equal(0x80320012u, WfpConstants.FWP_E_TIMEOUT);
        Assert.Equal(0x80320016u, WfpConstants.FWP_E_INCOMPATIBLE_LIFETIME);
    }

    [Fact]
    public void IsTransientBfeError_RetriesOnlyStartupTransientCodes()
    {
        Assert.True(WfpManager.IsTransientBfeError(WfpConstants.EPT_S_NOT_REGISTERED));
        Assert.True(WfpManager.IsTransientBfeError(WfpConstants.RPC_S_SERVER_UNAVAILABLE));
        Assert.True(WfpManager.IsTransientBfeError(WfpConstants.RPC_S_UNKNOWN_IF));
        Assert.True(WfpManager.IsTransientBfeError(WfpConstants.FWP_E_TIMEOUT));

        Assert.False(WfpManager.IsTransientBfeError(0u));
        Assert.False(WfpManager.IsTransientBfeError(WfpConstants.ERROR_ACCESS_DENIED));
        Assert.False(WfpManager.IsTransientBfeError(WfpConstants.E_ACCESSDENIED));
        Assert.False(WfpManager.IsTransientBfeError(0x00000032u)); // ERROR_NOT_SUPPORTED
        Assert.False(WfpManager.IsTransientBfeError(WfpConstants.FWP_E_ALREADY_EXISTS));
    }

    [Fact]
    public void BuildSecurityDescriptorBytes_ProducesValidBinarySecurityDescriptors()
    {
        byte[] sysOnly = WfpManager.BuildSecurityDescriptorBytes(WfpManager.SddlSystemOnly);
        Assert.NotNull(sysOnly);
        Assert.NotEmpty(sysOnly);
        var parsedSysOnly = new RawSecurityDescriptor(sysOnly, 0);
        Assert.NotNull(parsedSysOnly.DiscretionaryAcl);
        Assert.Equal(1, parsedSysOnly.DiscretionaryAcl!.Count);

        byte[] sysServices = WfpManager.BuildSecurityDescriptorBytes(WfpManager.SddlSystemServices);
        Assert.NotNull(sysServices);
        Assert.NotEmpty(sysServices);
        var parsedSysServices = new RawSecurityDescriptor(sysServices, 0);
        Assert.NotNull(parsedSysServices.DiscretionaryAcl);
        Assert.Equal(3, parsedSysServices.DiscretionaryAcl!.Count);
    }

    [Fact]
    public async Task AllowIpTemporary_ConcurrentSameIp_DeduplicatesAtomically()
    {
        var ip = IPAddress.Parse("203.0.113.10");
        using var startGate = new ManualResetEventSlim(false);

        var tasks = Enumerable.Range(0, 50).Select(i => Task.Run(() =>
        {
            startGate.Wait();
            return _manager.AllowIpTemporary(ip, TimeSpan.FromSeconds(60 + i));
        })).ToArray();

        startGate.Set();
        ulong[] ids = await Task.WhenAll(tasks);

        Assert.Equal(1, _manager.ActiveDynamicRulesCount);
        Assert.All(ids, id => Assert.NotEqual(0ul, id));
        Assert.Single(ids.Distinct());
    }

    [Fact]
    public void RemoveDynamicRules_RemovesSpecifiedBatch()
    {
        ulong id1 = _manager.AllowIpTemporary(IPAddress.Parse("198.51.100.1"), TimeSpan.FromSeconds(60));
        ulong id2 = _manager.AllowIpTemporary(IPAddress.Parse("198.51.100.2"), TimeSpan.FromSeconds(60));
        ulong id3 = _manager.AllowIpTemporary(IPAddress.Parse("198.51.100.3"), TimeSpan.FromSeconds(60));

        Assert.Equal(3, _manager.ActiveDynamicRulesCount);

        _manager.RemoveDynamicRules(new[] { id1, id2, 999_999_999ul });
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);

        _manager.RemoveDynamicRules(new[] { id3 });
        Assert.Equal(0, _manager.ActiveDynamicRulesCount);
    }

    [Fact]
    public void AllowIpTemporary_ExceedingMaxDynamicRules_EvictsEarliestExpiring()
    {
        ulong firstId = 0;
        ulong lastId = 0;
        int total = WfpManager.MaxDynamicRules + 20;

        for (int i = 0; i < total; i++)
        {
            var ip = new IPAddress(new byte[] { 198, 18, (byte)(i >> 8), (byte)(i & 0xFF) });
            ulong id = _manager.AllowIpTemporary(ip, TimeSpan.FromSeconds(60 + i));
            if (i == 0) firstId = id;
            if (i == total - 1) lastId = id;
        }

        Assert.Equal(WfpManager.MaxDynamicRules, _manager.ActiveDynamicRulesCount);

        // La regla 0 (menor ExpiresAt) debió ser evictada: volver a agregarla genera nuevo ID
        ulong readdedFirstId = _manager.AllowIpTemporary(
            new IPAddress(new byte[] { 198, 18, 0, 0 }),
            TimeSpan.FromSeconds(5000));
        Assert.NotEqual(firstId, readdedFirstId);

        // La última regla (mayor ExpiresAt) sigue activa con el mismo ID
        int lastIndex = total - 1;
        ulong readdedLastId = _manager.AllowIpTemporary(
            new IPAddress(new byte[] { 198, 18, (byte)(lastIndex >> 8), (byte)(lastIndex & 0xFF) }),
            TimeSpan.FromSeconds(5000));
        Assert.Equal(lastId, readdedLastId);
    }

    [Fact]
    public void RunHealthCheck_ReturnsStatusWithoutCallingRollback()
    {
        _manager.AllowIpTemporary(IPAddress.Parse("93.184.216.34"), TimeSpan.FromSeconds(60));

        string report = _manager.RunHealthCheck();

        Assert.True(_manager.IsActive);
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);
        Assert.Contains("IsActive=True", report);
        Assert.Contains("IsDynamicSessionActive=", report);
        Assert.Contains("ActiveDynamicRulesCount=1", report);
        Assert.Contains("AllowLocalNetwork=", report);
    }

    [Fact]
    public void AllowIpPortTemporary_CreatesDistinctRulesPerPortAndProtocol_AndCleansLookupKeyOnRemove()
    {
        var ip = IPAddress.Parse("200.115.192.29");
        ulong udpDnsId = _manager.AllowIpPortTemporary(ip, 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(60));
        ulong tcpDnsId = _manager.AllowIpPortTemporary(ip, 53, WfpConstants.IPPROTO_TCP, TimeSpan.FromSeconds(60));
        ulong httpsId = _manager.AllowIpPortTemporary(ip, 443, WfpConstants.IPPROTO_TCP, TimeSpan.FromSeconds(60));
        ulong fullIpId = _manager.AllowIpTemporary(ip, TimeSpan.FromSeconds(60));

        Assert.Equal(4, _manager.ActiveDynamicRulesCount);
        Assert.Equal(4, new[] { udpDnsId, tcpDnsId, httpsId, fullIpId }.Distinct().Count());

        // Repetir mismo (IP, puerto, protocolo) deduplica y extiende TTL
        ulong sameUdpId = _manager.AllowIpPortTemporary(ip, 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(120));
        Assert.Equal(udpDnsId, sameUdpId);
        Assert.Equal(4, _manager.ActiveDynamicRulesCount);

        // Revocar las reglas de puerto 53 limpia también la clave compuesta en _ipToFilterId
        _manager.RemoveDynamicRules(new[] { udpDnsId, tcpDnsId });
        Assert.Equal(2, _manager.ActiveDynamicRulesCount);

        ulong readdedUdpId = _manager.AllowIpPortTemporary(ip, 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(60));
        Assert.NotEqual(udpDnsId, readdedUdpId);
        Assert.Equal(3, _manager.ActiveDynamicRulesCount);
    }

    [Fact]
    public async Task AllowIpPortTemporary_ConcurrentSameIpPort_DeduplicatesAtomically()
    {
        var ip = IPAddress.Parse("200.115.192.30");
        using var startGate = new ManualResetEventSlim(false);

        var tasks = Enumerable.Range(0, 40).Select(i => Task.Run(() =>
        {
            startGate.Wait();
            return _manager.AllowIpPortTemporary(ip, 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(60 + i));
        })).ToArray();

        startGate.Set();
        ulong[] ids = await Task.WhenAll(tasks);

        Assert.Equal(1, _manager.ActiveDynamicRulesCount);
        Assert.All(ids, id => Assert.NotEqual(0ul, id));
        Assert.Single(ids.Distinct());
    }

    [Fact]
    public void AllowIpPortTemporary_ExceedingMaxDynamicRules_EvictsAndCleansCompositeLookupKey()
    {
        ulong firstId = 0;
        int total = WfpManager.MaxDynamicRules + 10;

        for (int i = 0; i < total; i++)
        {
            var ip = new IPAddress(new byte[] { 198, 19, (byte)(i >> 8), (byte)(i & 0xFF) });
            ulong id = _manager.AllowIpPortTemporary(ip, 443, WfpConstants.IPPROTO_TCP, TimeSpan.FromSeconds(60 + i));
            if (i == 0) firstId = id;
        }

        Assert.Equal(WfpManager.MaxDynamicRules, _manager.ActiveDynamicRulesCount);

        ulong readdedFirstId = _manager.AllowIpPortTemporary(
            new IPAddress(new byte[] { 198, 19, 0, 0 }),
            443,
            WfpConstants.IPPROTO_TCP,
            TimeSpan.FromSeconds(5000));
        Assert.NotEqual(firstId, readdedFirstId);
    }

    [Fact]
    public void AllowIpPortTemporary_RejectsPortZeroAndNormalizesIpv4MappedIpv6()
    {
        Assert.Equal(0ul, _manager.AllowIpPortTemporary(IPAddress.Parse("200.115.192.29"), 0, WfpConstants.IPPROTO_TCP, TimeSpan.FromSeconds(60)));
        Assert.Equal(0ul, _manager.AllowIpPortTemporary(IPAddress.Any, 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(60)));
        Assert.Equal(0, _manager.ActiveDynamicRulesCount);

        ulong v4Id = _manager.AllowIpPortTemporary(IPAddress.Parse("200.115.192.29"), 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(60));
        ulong mappedId = _manager.AllowIpPortTemporary(IPAddress.Parse("::ffff:200.115.192.29"), 53, WfpConstants.IPPROTO_UDP, TimeSpan.FromSeconds(120));
        Assert.Equal(v4Id, mappedId);
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);
    }

    [Fact]
    public void FwpV6AddrAndMask_MarshalsBigEndianPrefixAndPrefixLengthIn17Bytes()
    {
        var linkLocal = new FWP_V6_ADDR_AND_MASK
        {
            addr = new byte[] { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            prefixLength = 10
        };

        int size = Marshal.SizeOf<FWP_V6_ADDR_AND_MASK>();
        Assert.Equal(17, size);

        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(linkLocal, ptr, false);
            byte[] raw = new byte[size];
            Marshal.Copy(ptr, raw, 0, size);

            Assert.Equal(0xFE, raw[0]);
            Assert.Equal(0x80, raw[1]);
            for (int i = 2; i < 16; i++) Assert.Equal(0, raw[i]);
            Assert.Equal(10, raw[16]);
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    [Fact]
    public void AllowIpTemporary_AfterRollback_ReturnsZeroAndAddsNoRules()
    {
        ulong before = _manager.AllowIpTemporary(IPAddress.Parse("93.184.216.34"), TimeSpan.FromSeconds(60));
        Assert.NotEqual(0ul, before);
        Assert.Equal(1, _manager.ActiveDynamicRulesCount);

        _manager.Rollback();
        Assert.False(_manager.IsActive);
        Assert.Equal(0, _manager.ActiveDynamicRulesCount);

        Assert.Equal(0ul, _manager.AllowIpTemporary(IPAddress.Parse("1.1.1.1"), TimeSpan.FromSeconds(60)));
        Assert.Equal(0ul, _manager.AllowIpPortTemporary(IPAddress.Parse("1.1.1.1"), 443, WfpConstants.IPPROTO_TCP, TimeSpan.FromSeconds(60)));
        Assert.Equal(0, _manager.ActiveDynamicRulesCount);
    }

    [Fact]
    public void AllowIpTemporary_WhenRollbackRunsBetweenKernelInsertAndRegistration_DoesNotCreatePhantomRule()
    {
        using var manager = new WfpManager(NullLogger<WfpManager>.Instance);
        var baseHandle = new IntPtr(100);
        var dynHandle = new IntPtr(200);
        ulong nextId = 300;
        var closedHandles = new System.Collections.Generic.List<IntPtr>();

        manager.ConfigureFakeKernelHandlesForTests(baseHandle, dynHandle);
        manager.AddFilterOverrideForTests = (IPAddress ip, ushort? port, byte? proto, IntPtr handle, out uint status) =>
        {
            status = 0;
            return ++nextId;
        };
        manager.CloseEngineOverrideForTests = handle =>
        {
            closedHandles.Add(handle);
            return 0;
        };
        manager.DeleteFilterOverrideForTests = (handle, id) => 0;
        manager.BeforeRegisterDynamicRuleForTests = () => manager.Rollback();

        ulong returnedId = manager.AllowIpTemporary(IPAddress.Parse("93.184.216.34"), TimeSpan.FromSeconds(60));

        Assert.Equal(0ul, returnedId);
        Assert.False(manager.IsActive);
        Assert.Equal(0, manager.ActiveDynamicRulesCount);
        Assert.Contains(dynHandle, closedHandles);
        Assert.Contains(baseHandle, closedHandles);
    }

    [Theory]
    [InlineData(WfpConstants.FWP_E_INCOMPATIBLE_LIFETIME)]
    [InlineData(WfpConstants.FWP_E_WRONG_SESSION)]
    public void AllowIpTemporary_WhenDynamicSessionFailsAndCloses_InvalidatesPriorRulesAndIssuesNewIds(uint failureStatus)
    {
        using var manager = new WfpManager(NullLogger<WfpManager>.Instance);
        var baseHandle = new IntPtr(100);
        var dynHandle = new IntPtr(200);
        ulong dynNextId = 1000;
        ulong baseNextId = 2000;
        bool failDynamicNext = false;
        var closedHandles = new System.Collections.Generic.List<IntPtr>();

        manager.ConfigureFakeKernelHandlesForTests(baseHandle, dynHandle);
        manager.AddFilterOverrideForTests = (IPAddress ip, ushort? port, byte? proto, IntPtr handle, out uint status) =>
        {
            if (handle == dynHandle)
            {
                if (failDynamicNext)
                {
                    status = failureStatus;
                    return 0;
                }
                status = 0;
                return ++dynNextId;
            }

            status = 0;
            return ++baseNextId;
        };
        manager.CloseEngineOverrideForTests = handle =>
        {
            closedHandles.Add(handle);
            return 0;
        };
        manager.DeleteFilterOverrideForTests = (handle, id) => 0;

        var firstIp = IPAddress.Parse("93.184.216.34");
        ulong firstDynId = manager.AllowIpTemporary(firstIp, TimeSpan.FromSeconds(60));
        Assert.Equal(1001ul, firstDynId);
        Assert.True(manager.IsDynamicSessionActive);
        Assert.Equal(1, manager.ActiveDynamicRulesCount);

        // Siguiente regla falla en sesión dinámica -> se cierra dynHandle, limpia mapas previos y cae a baseHandle
        failDynamicNext = true;
        ulong secondBaseId = manager.AllowIpTemporary(IPAddress.Parse("151.101.1.69"), TimeSpan.FromSeconds(60));
        Assert.Equal(2001ul, secondBaseId);
        Assert.False(manager.IsDynamicSessionActive);
        Assert.Single(closedHandles);
        Assert.Equal(dynHandle, closedHandles[0]);
        Assert.Equal(1, manager.ActiveDynamicRulesCount);

        // Volver a pedir la primera IP NO debe devolver el ID muerto 1001 de la sesión cerrada
        ulong reissuedFirstId = manager.AllowIpTemporary(firstIp, TimeSpan.FromSeconds(60));
        Assert.Equal(2002ul, reissuedFirstId);
        Assert.NotEqual(firstDynId, reissuedFirstId);
        Assert.Equal(2, manager.ActiveDynamicRulesCount);
    }
}
