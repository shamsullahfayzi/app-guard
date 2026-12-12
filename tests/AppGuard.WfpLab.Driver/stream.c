// Demand-start driver for the isolated, fixed-path Phase 3 fixture.
#include <ntifs.h>
#include <initguid.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <wdmsec.h>

DEFINE_GUID(labClass,0xd32845b3,0xac03,0x41f0,0x9c,0x01,0x83,0xb3,0xb7,0x20,0xa8,0x22);
static const GUID keys[] = {
    {0xb517b162,0x66fe,0x4592,{0xba,0x42,0xf8,0x95,0x44,0x64,0x91,0x10}},
    {0xb517b162,0x66fe,0x4592,{0xba,0x42,0xf8,0x95,0x44,0x64,0x91,0x11}},
    {0xb517b162,0x66fe,0x4592,{0xba,0x42,0xf8,0x95,0x44,0x64,0x91,0x12}},
    {0xb517b162,0x66fe,0x4592,{0xba,0x42,0xf8,0x95,0x44,0x64,0x91,0x13}}
};
static const GUID *layers[] = {&FWPM_LAYER_STREAM_V4,&FWPM_LAYER_STREAM_V6,
    &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6};
static UINT32 ids[4];
static HANDLE engine;
static volatile LONG denyReceives, associationFailed, taggedFlows;
typedef struct {
    UINT32 family, compartment;
    UCHAR local[16], remote[16];
    UINT16 localPort, remotePort;
} TCP_KEY;
C_ASSERT(sizeof(TCP_KEY) == 44);
#define MAX_EXISTING 128
static TCP_KEY existing[MAX_EXISTING];
static ULONG existingCount;
static UINT64 generation;
static KSPIN_LOCK flowLock;
static WCHAR enrolledId[512];
static UINT32 enrolledSize;

typedef struct { ULONG local, remote, localPort, remotePort, compartment; } FIELD_INDEX;
#define INDEX(layer) {FWPS_FIELD_##layer##_IP_LOCAL_ADDRESS,FWPS_FIELD_##layer##_IP_REMOTE_ADDRESS,FWPS_FIELD_##layer##_IP_LOCAL_PORT,FWPS_FIELD_##layer##_IP_REMOTE_PORT,FWPS_FIELD_##layer##_COMPARTMENT_ID}
static const FIELD_INDEX indices[] = {INDEX(STREAM_V4),INDEX(STREAM_V6),INDEX(ALE_FLOW_ESTABLISHED_V4),INDEX(ALE_FLOW_ESTABLISHED_V6)};
static BOOLEAN extractKey(const FWPS_INCOMING_VALUES0 *v,ULONG index,TCP_KEY *key)
{
    const FIELD_INDEX *f = &indices[index];
    const FWPS_INCOMING_VALUE0 *values = v->incomingValue;
    if (v->valueCount <= f->compartment || values[f->compartment].value.type != FWP_UINT32) return FALSE;
    key->family = (index & 1) ? 6 : 4;
    key->compartment = values[f->compartment].value.uint32;
    key->localPort = values[f->localPort].value.uint16;
    key->remotePort = values[f->remotePort].value.uint16;
    if (key->family == 6) {
        if (values[f->local].value.type != FWP_BYTE_ARRAY16_TYPE || values[f->remote].value.type != FWP_BYTE_ARRAY16_TYPE) return FALSE;
        RtlCopyMemory(key->local,values[f->local].value.byteArray16->byteArray16,16);
        RtlCopyMemory(key->remote,values[f->remote].value.byteArray16->byteArray16,16);
    } else {
        UINT32 l = RtlUlongByteSwap(values[f->local].value.uint32);
        UINT32 r = RtlUlongByteSwap(values[f->remote].value.uint32);
        RtlCopyMemory(key->local,&l,4); RtlCopyMemory(key->remote,&r,4);
    }
    return TRUE;
}

static void NTAPI classify(const FWPS_INCOMING_VALUES0 *v,const FWPS_INCOMING_METADATA_VALUES0 *m,
    void *data,const void *classifyContext,const FWPS_FILTER1 *filter,UINT64 context,FWPS_CLASSIFY_OUT0 *out)
{
    TCP_KEY key = {0};
    KIRQL irql;
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    if (v->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4 || v->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6) {
        BOOLEAN v6 = v->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6;
        const FWP_VALUE0 *owner = &v->incomingValue[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_ALE_APP_ID : FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID].value;
        BOOLEAN valid = extractKey(v,v6 ? 3 : 2,&key);
        if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = FWP_ACTION_CONTINUE;
        KeAcquireSpinLock(&flowLock,&irql);
        ++generation;
        // Retire a snapshot association before a replacement connection can receive data.
        for (ULONG i=existingCount;i>0;--i) {
            if (!valid || RtlEqualMemory(&existing[i-1],&key,sizeof(key))) existing[i-1] = existing[--existingCount];
        }
        KeReleaseSpinLock(&flowLock,irql);
        if (owner->type != FWP_BYTE_BLOB_TYPE || !owner->byteBlob || owner->byteBlob->size != enrolledSize ||
            !RtlEqualMemory(owner->byteBlob->data,enrolledId,enrolledSize)) return;
        if (!(m->currentMetadataValues & FWPS_METADATA_FIELD_FLOW_HANDLE) ||
            !NT_SUCCESS(FwpsFlowAssociateContext0(m->flowHandle, v6 ? FWPS_LAYER_STREAM_V6 : FWPS_LAYER_STREAM_V4,
                ids[v6 ? 1 : 0], 1))) InterlockedExchange(&associationFailed,1);
        else InterlockedIncrement(&taggedFlows);
        return;
    }
    out->actionType = FWP_ACTION_CONTINUE;
    if (InterlockedCompareExchange(&denyReceives,0,0) && data) {
        FWPS_STREAM_CALLOUT_IO_PACKET0 *packet = data;
        if (!context) {
            BOOLEAN match = FALSE;
            if (!extractKey(v,v->layerId == FWPS_LAYER_STREAM_V6 ? 1 : 0,&key)) return;
            KeAcquireSpinLock(&flowLock,&irql);
            for (ULONG i=0;i<existingCount;++i) {
                if (RtlEqualMemory(&existing[i],&key,sizeof(key))) { match = TRUE; break; }
            }
            KeReleaseSpinLock(&flowLock,irql);
            if (!match) return;
        }
        if (packet->streamData && (packet->streamData->flags & FWPS_STREAM_FLAG_RECEIVE)) {
            packet->streamAction = FWPS_STREAM_ACTION_DROP_CONNECTION;
            out->actionType = FWP_ACTION_NONE;
            out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
    }
}
static NTSTATUS NTAPI notify(FWPS_CALLOUT_NOTIFY_TYPE type,const GUID *key,FWPS_FILTER1 *filter)
{ UNREFERENCED_PARAMETER(type); UNREFERENCED_PARAMETER(key); UNREFERENCED_PARAMETER(filter); return STATUS_SUCCESS; }
static void NTAPI deleted(UINT16 layer,UINT32 id,UINT64 ctx)
{ UNREFERENCED_PARAMETER(layer); UNREFERENCED_PARAMETER(id); UNREFERENCED_PARAMETER(ctx); InterlockedDecrement(&taggedFlows); }

static NTSTATUS dispatch(PDEVICE_OBJECT device,PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR bytes = 0;
    KIRQL irql;
    UNREFERENCED_PARAMETER(device);
    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        switch (stack->Parameters.DeviceIoControl.IoControlCode) {
        case CTL_CODE(FILE_DEVICE_UNKNOWN,0x803,METHOD_BUFFERED,FILE_WRITE_ACCESS):
            if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(generation)) { status=STATUS_BUFFER_TOO_SMALL; break; }
            KeAcquireSpinLock(&flowLock,&irql);
            RtlCopyMemory(irp->AssociatedIrp.SystemBuffer,&generation,sizeof(generation));
            KeReleaseSpinLock(&flowLock,irql);
            bytes = sizeof(generation);
            break;
        case CTL_CODE(FILE_DEVICE_UNKNOWN,0x804,METHOD_BUFFERED,FILE_WRITE_ACCESS): {
            ULONG length = stack->Parameters.DeviceIoControl.InputBufferLength;
            UCHAR *input = irp->AssociatedIrp.SystemBuffer;
            if (length <= sizeof(generation) || length > sizeof(generation)+sizeof(existing) ||
                (length-sizeof(generation)) % sizeof(TCP_KEY)) { status=STATUS_INVALID_PARAMETER; break; }
            KeAcquireSpinLock(&flowLock,&irql);
            if (!RtlEqualMemory(input,&generation,sizeof(generation))) status=STATUS_RETRY;
            else if (associationFailed) status=STATUS_DEVICE_NOT_READY;
            else {
                existingCount=(length-sizeof(generation))/sizeof(TCP_KEY);
                RtlCopyMemory(existing,input+sizeof(generation),length-sizeof(generation));
                InterlockedExchange(&denyReceives,1);
            }
            KeReleaseSpinLock(&flowLock,irql);
            break;
        }
        case CTL_CODE(FILE_DEVICE_UNKNOWN,0x801,METHOD_BUFFERED,FILE_WRITE_ACCESS):
            InterlockedExchange(&denyReceives,1);
            if (associationFailed || taggedFlows < 1) status = STATUS_DEVICE_NOT_READY;
            break;
        case CTL_CODE(FILE_DEVICE_UNKNOWN,0x802,METHOD_BUFFERED,FILE_WRITE_ACCESS):
            KeAcquireSpinLock(&flowLock,&irql);
            InterlockedExchange(&denyReceives,0); existingCount=0;
            KeReleaseSpinLock(&flowLock,irql); break;
        default: status = STATUS_INVALID_DEVICE_REQUEST;
        }
    }
    irp->IoStatus.Status = status; irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp,IO_NO_INCREMENT); return status;
}

static NTSTATUS registerPolicy(PDEVICE_OBJECT device,FWP_BYTE_BLOB *app)
{
    FWPM_SESSION0 session = {0};
    FWPM_SUBLAYER0 sub = {0};
    NTSTATUS status;
    if (app->size > sizeof(enrolledId)) return STATUS_INVALID_PARAMETER;
    enrolledSize=app->size; RtlCopyMemory(enrolledId,app->data,enrolledSize);
    KeInitializeSpinLock(&flowLock);
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL,RPC_C_AUTHN_WINNT,NULL,&session,&engine);
    if (!NT_SUCCESS(status)) return status;
    status = FwpmTransactionBegin0(engine,0);
    if (!NT_SUCCESS(status)) return status;
    sub.subLayerKey = labClass; sub.displayData.name = L"AppGuard lab stream"; sub.weight = 0x8110;
    status = FwpmSubLayerAdd0(engine,&sub,NULL);
    for (ULONG i=0; NT_SUCCESS(status) && i<4; ++i) {
        FWPS_CALLOUT1 runtime = {0};
        FWPM_CALLOUT0 definition = {0};
        FWPM_FILTER0 policy = {0};
        FWPM_FILTER_CONDITION0 conditions[2] = {0};
        runtime.calloutKey = keys[i]; runtime.classifyFn = classify; runtime.notifyFn = notify;
        if (i < 2) { runtime.flowDeleteFn = deleted; runtime.flags = FWP_CALLOUT_FLAG_ALLOW_MID_STREAM_INSPECTION; }
        status = FwpsCalloutRegister1(device,&runtime,&ids[i]);
        if (!NT_SUCCESS(status)) break;
        definition.calloutKey = keys[i]; definition.applicableLayer = *layers[i];
        definition.displayData.name = L"AppGuard fixture flow classification";
        status = FwpmCalloutAdd0(engine,&definition,NULL,NULL);
        if (!NT_SUCCESS(status)) break;
        policy.displayData.name = definition.displayData.name; policy.layerKey = *layers[i]; policy.subLayerKey = labClass;
        policy.action.type = i < 2 ? FWP_ACTION_CALLOUT_UNKNOWN : FWP_ACTION_CALLOUT_INSPECTION;
        policy.action.calloutKey = keys[i];
        if (i >= 2) {
            conditions[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL; conditions[0].matchType = FWP_MATCH_EQUAL;
            conditions[0].conditionValue.type = FWP_UINT8; conditions[0].conditionValue.uint8 = 6;
            policy.numFilterConditions = 1; policy.filterCondition = conditions;
        }
        status = FwpmFilterAdd0(engine,&policy,NULL,NULL);
    }
    if (NT_SUCCESS(status)) status = FwpmTransactionCommit0(engine);
    else FwpmTransactionAbort0(engine);
    return status;
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver,PUNICODE_STRING registry)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\AppGuardStreamLab");
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\AppGuardStreamLab");
    UNICODE_STRING acl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    UNICODE_STRING drive = RTL_CONSTANT_STRING(L"\\GLOBAL??\\C:");
    UNICODE_STRING suffix = RTL_CONSTANT_STRING(L"\\Program Files\\AppGuard-Phase3\\Enrolled\\AppGuard.WfpLab.exe");
    WCHAR buffer[512] = {0};
    UNICODE_STRING path = {0,sizeof(buffer)-sizeof(WCHAR),buffer}, lower = {0};
    OBJECT_ATTRIBUTES attributes;
    PDEVICE_OBJECT device = NULL;
    HANDLE handle;
    FWP_BYTE_BLOB app;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registry);
    InitializeObjectAttributes(&attributes,&drive,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    status = ZwOpenSymbolicLinkObject(&handle,GENERIC_READ,&attributes);
    if (!NT_SUCCESS(status)) return status;
    status = ZwQuerySymbolicLinkObject(handle,&path,NULL); ZwClose(handle);
    if (NT_SUCCESS(status)) status = RtlAppendUnicodeStringToString(&path,&suffix);
    if (NT_SUCCESS(status)) status = RtlDowncaseUnicodeString(&lower,&path,TRUE);
    if (!NT_SUCCESS(status)) return status;
    app.size = path.Length + sizeof(WCHAR);
    RtlCopyMemory(buffer,lower.Buffer,lower.Length); buffer[lower.Length/sizeof(WCHAR)] = 0;
    app.data = (UINT8 *)buffer; RtlFreeUnicodeString(&lower);
    status = IoCreateDeviceSecure(driver,0,&name,FILE_DEVICE_UNKNOWN,FILE_DEVICE_SECURE_OPEN,FALSE,&acl,&labClass,&device);
    if (!NT_SUCCESS(status)) return status;
    driver->MajorFunction[IRP_MJ_CREATE] = dispatch; driver->MajorFunction[IRP_MJ_CLOSE] = dispatch;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch;
    status = IoCreateSymbolicLink(&link,&name);
    if (NT_SUCCESS(status)) {
        status = registerPolicy(device,&app);
        if (!NT_SUCCESS(status)) IoDeleteSymbolicLink(&link);
    }
    if (!NT_SUCCESS(status)) {
        if (engine) FwpmEngineClose0(engine);
        for (int i=3;i>=0;--i) if (ids[i]) FwpsCalloutUnregisterById0(ids[i]);
        IoDeleteDevice(device);
    } else device->Flags &= ~DO_DEVICE_INITIALIZING;
    return status;
}
