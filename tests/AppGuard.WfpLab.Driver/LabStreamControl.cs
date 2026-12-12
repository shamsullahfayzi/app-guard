using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AppGuardLabStream {
    [DllImport("iphlpapi.dll")]
    static extern uint GetCurrentThreadCompartmentId();
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, uint reserved);
    [DllImport("kernel32.dll", SetLastError=true, EntryPoint="DeviceIoControl")]
    static extern bool Exchange(SafeFileHandle handle,uint code,byte[] input,int inputSize,[Out] byte[] output,int outputSize,out int returned,IntPtr async);

    // MIB_TCPTABLE_OWNER_PID and MIB_TCP6TABLE_OWNER_PID use network-order port bytes.
    static void AppendOwnedConnections(BinaryWriter writer, HashSet<int> owners, bool v6, uint compartment) {
        int family = v6 ? 23 : 2;
        int size = 0;
        uint error = GetExtendedTcpTable(IntPtr.Zero,ref size,false,family,5,0);
        if (error != 122) throw new Win32Exception((int)error);
        for (int attempt=0; attempt<4; attempt++) {
            if (size < 4 || size > 32*1024*1024) throw new InvalidDataException("Unexpected TCP table size.");
            int capacity = size;
            IntPtr table = Marshal.AllocHGlobal(capacity);
            try {
                error = GetExtendedTcpTable(table,ref size,false,family,5,0);
                if (error == 122) continue;
                if (error != 0) throw new Win32Exception((int)error);
                int stride = v6 ? 56 : 24;
                int count = Marshal.ReadInt32(table);
                if (count < 0 || count > (capacity-4)/stride) throw new InvalidDataException("Incomplete TCP table.");
                for (int i=0; i<count; i++) {
                    IntPtr row = IntPtr.Add(table,4+i*stride);
                    if (!owners.Contains(Marshal.ReadInt32(row,v6 ? 52 : 20))) continue;
                    int state = Marshal.ReadInt32(row,v6 ? 48 : 0);
                    if (state < 5 || state > 10) continue;
                    if (v6 && (Marshal.ReadInt32(row,16)!=0 || Marshal.ReadInt32(row,40)!=0))
                        throw new InvalidDataException("Scoped IPv6 endpoint requires interface identity.");
                    writer.Write(v6 ? 6 : 4);
                    writer.Write(compartment);
                    foreach(int offset in (v6 ? new int[]{0,24} : new int[]{4,12})) {
                        byte[] address = new byte[16];
                        Marshal.Copy(IntPtr.Add(row,offset),address,0,v6 ? 16 : 4);
                        writer.Write(address);
                    }
                    foreach(int offset in (v6 ? new int[]{20,44} : new int[]{8,16}))
                        writer.Write((ushort)((Marshal.ReadByte(row,offset)<<8)|Marshal.ReadByte(row,offset+1)));
                    if (writer.BaseStream.Length > 8+44*128) throw new InvalidDataException("Fixture connection limit exceeded.");
                }
                return;
            } finally { Marshal.FreeHGlobal(table); }
        }
        throw new IOException("TCP table changed repeatedly.");
    }
    public static int ActivateExisting(string enrolled) {
        using (var h=CreateFile(@"\\.\AppGuardStreamLab",0x40000000,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            for(int attempt=0;attempt<4;attempt++) {
                byte[] generation = new byte[8];
                int returned;
                if (!Exchange(h,0x22A00C,null,0,generation,8,out returned,IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (returned!=8) throw new IOException("Missing flow generation.");
                var processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(enrolled));
                try {
                    var owners = new HashSet<int>();
                    foreach(var p in processes) {
                        if (p.Handle==IntPtr.Zero) throw new IOException("Cannot retain process handle.");
                        if (String.Equals(p.MainModule.FileName,enrolled,StringComparison.OrdinalIgnoreCase)) owners.Add(p.Id);
                    }
                    using(var writer = new BinaryWriter(new MemoryStream())) {
                        writer.Write(generation);
                        uint compartment = GetCurrentThreadCompartmentId();
                        AppendOwnedConnections(writer,owners,false,compartment);
                        AppendOwnedConnections(writer,owners,true,compartment);
                        foreach(var p in processes) if (owners.Contains(p.Id) && p.HasExited)
                            throw new IOException("Enrolled process exited during snapshot.");
                        byte[] snapshot=((MemoryStream)writer.BaseStream).ToArray();
                        if (snapshot.Length==8) throw new IOException("No established enrolled TCP endpoint found.");
                        if (Exchange(h,0x22A010,snapshot,snapshot.Length,null,0,out returned,IntPtr.Zero))
                            return (snapshot.Length-8)/44;
                        int error = Marshal.GetLastWin32Error();
                        if (error!=1237) throw new Win32Exception(error);
                    }
                } finally { foreach(var p in processes) p.Dispose(); }
            }
            throw new IOException("Connection generation changed during every snapshot.");
        }
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle file,uint code,IntPtr input,uint size,IntPtr output,uint capacity,out uint returned,IntPtr async);
    public static void SetDeny(bool deny) {
        using(var h=CreateFile(@"\\.\AppGuardStreamLab",0x40000000,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if(h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            uint returned;
            if(!DeviceIoControl(h,deny ? 0x22A004u : 0x22A008u,IntPtr.Zero,0,IntPtr.Zero,0,out returned,IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
