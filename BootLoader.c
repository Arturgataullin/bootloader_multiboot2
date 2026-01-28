#include <Uefi.h>
#include <PiDxe.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/DxeServicesLib.h>

#include <Protocol/LoadedImage.h>
#include <Protocol/GraphicsOutput.h>

#define MB2_HEADER_MAGIC  0xE85250D6

#define MB2_BOOT_MAGIC    0x36D76289

#define MB2_INFO_TAG_TYPE_END                 0
#define MB2_INFO_TAG_TYPE_FRAMEBUFFER         8
#define MB2_INFO_TAG_TYPE_EFI64_SYSTEM_TABLE  12
#define MB2_INFO_TAG_TYPE_EFI_BS              18

#define MB2_HDR_TAG_TYPE_END          0
#define MB2_HDR_TAG_TYPE_EFI64_ENTRY  9

#define MB2_ALIGN8(x)  (((x) + 7) & ~((UINTN)7))

#pragma pack(1)

typedef struct {
  UINT32 Magic;
  UINT32 Architecture;
  UINT32 HeaderLength;
  UINT32 Checksum;
} MB2_HEADER;

typedef struct {
  UINT16 Type;
  UINT16 Flags;
  UINT32 Size;
} MB2_HEADER_TAG;

typedef struct {
  UINT16 Type;
  UINT16 Flags;
  UINT32 Size;
  UINT64 EntryAddress;
} MB2_HEADER_TAG_EFI64_ENTRY;

typedef struct {
  UINT32 Type;
  UINT32 Size;
} MB2_INFO_TAG;

typedef struct {
  UINT32 Type;
  UINT32 Size;
  UINT64 FramebufferAddr;
  UINT32 FramebufferPitch;
  UINT32 FramebufferWidth;
  UINT32 FramebufferHeight;
  UINT8  FramebufferBpp;
  UINT8  FramebufferType;
  UINT16 Reserved;
} MB2_INFO_TAG_FRAMEBUFFER;

typedef struct {
  UINT32 Type;
  UINT32 Size;
  UINT64 EfiSystemTable;
} MB2_INFO_TAG_EFI64;

typedef struct {
  UINT32 Type;
  UINT32 Size;
} MB2_INFO_TAG_EFI_BS;

#pragma pack()

VOID
EFIAPI
JumpToUefiKernel (
  VOID *KernelStart,
  VOID *KernelBootParams
  );


STATIC
EFI_STATUS
FindKernelHeader (
  IN  VOID   *Buffer,
  IN  UINTN  BufferSize,
  OUT UINTN  *HeaderOffset
  )
{
  if (!Buffer || !HeaderOffset || BufferSize < sizeof(MB2_HEADER)) {
    return EFI_INVALID_PARAMETER;
  }

  for (UINTN off = 0; off + sizeof(MB2_HEADER) <= BufferSize; off += 4) {
    MB2_HEADER *H = (MB2_HEADER *)((UINT8 *)Buffer + off);
    if (H->Magic == MB2_HEADER_MAGIC) {
      if (H->HeaderLength < sizeof(MB2_HEADER) ||
          off + H->HeaderLength > BufferSize) {
        return EFI_COMPROMISED_DATA;
      }
      *HeaderOffset = off;
      return EFI_SUCCESS;
    }
  }

  return EFI_NOT_FOUND;
}

STATIC
VOID *
FindKernelEntryPointFromHeader (
  IN VOID  *HeaderPtr
  )
{
  MB2_HEADER *H = (MB2_HEADER *)HeaderPtr;
  UINT8 *cur = (UINT8 *)H + sizeof(MB2_HEADER);
  UINT8 *end = (UINT8 *)H + H->HeaderLength;

  while (cur + sizeof(MB2_HEADER_TAG) <= end) {
    MB2_HEADER_TAG *t = (MB2_HEADER_TAG *)cur;

    /* End tag in header: type=0 size=8 */
    if (t->Type == MB2_HDR_TAG_TYPE_END && t->Size == 8) {
      break;
    }

    if (t->Type == MB2_HDR_TAG_TYPE_EFI64_ENTRY) {
      if (t->Size < sizeof(MB2_HEADER_TAG_EFI64_ENTRY)) {
        return NULL;
      }
      MB2_HEADER_TAG_EFI64_ENTRY *e = (MB2_HEADER_TAG_EFI64_ENTRY *)cur;
      return (VOID *)(UINTN)e->EntryAddress;
    }

    if (t->Size < 8) {
      break;
    }
    cur += MB2_ALIGN8(t->Size);
  }

  return NULL;
}


STATIC
EFI_STATUS
FillFramebufferTag (
  OUT MB2_INFO_TAG_FRAMEBUFFER *Tag
  )
{
  if (!Tag) return EFI_INVALID_PARAMETER;

  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
  EFI_STATUS Status = gBS->HandleProtocol(
                          gST->ConsoleOutHandle,
                          &gEfiGraphicsOutputProtocolGuid,
                          (VOID **)&Gop
                          );
  if (EFI_ERROR(Status)) {
    Status = gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
    if (EFI_ERROR(Status)) {
      return Status;
    }
  }

  ZeroMem(Tag, sizeof(*Tag));
  Tag->Type = MB2_INFO_TAG_TYPE_FRAMEBUFFER;
  Tag->Size = sizeof(MB2_INFO_TAG_FRAMEBUFFER);

  Tag->FramebufferAddr   = (UINT64)Gop->Mode->FrameBufferBase;
  Tag->FramebufferPitch  = (UINT32)Gop->Mode->Info->PixelsPerScanLine * 4;
  Tag->FramebufferWidth  = (UINT32)Gop->Mode->Info->HorizontalResolution;
  Tag->FramebufferHeight = (UINT32)Gop->Mode->Info->VerticalResolution;
  Tag->FramebufferBpp    = 32;
  Tag->FramebufferType   = 1;
  Tag->Reserved          = 0;

  return EFI_SUCCESS;
}


EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS Status;

  EFI_LOADED_IMAGE_PROTOCOL *LoadedImage = NULL;
  Status = gBS->HandleProtocol(
                  ImageHandle,
                  &gEfiLoadedImageProtocolGuid,
                  (VOID **)&LoadedImage
                  );
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR, "LoadedImage protocol error: %r\n", Status));
    return Status;
  }

  EFI_DEVICE_PATH_PROTOCOL *KernelPath =
      FileDevicePath(LoadedImage->DeviceHandle, L"\\kernel.bin");
  if (!KernelPath) {
    DEBUG((DEBUG_ERROR, "FileDevicePath failed\n"));
    return EFI_OUT_OF_RESOURCES;
  }

  UINT32 AuthStatus = 0;
  UINTN FileSize = 0;
  VOID *FileBuffer = GetFileBufferByFilePath(FALSE, KernelPath, &FileSize, &AuthStatus);
  if (!FileBuffer || FileSize == 0) {
    DEBUG((DEBUG_ERROR, "GetFileBufferByFilePath failed\n"));
    return EFI_NOT_FOUND;
  }

  UINTN HdrOff = 0;
  Status = FindKernelHeader(FileBuffer, FileSize, &HdrOff);
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR, "Multiboot2 header not found: %r\n", Status));
    return Status;
  }

  UINTN KernelSize = FileSize - HdrOff;
  UINTN Pages = (KernelSize + 0xFFF) / 0x1000;

  Print(L"\nFileSize=%lu, HdrOff=%lu, KernelSize=%lu, Pages=%lu\n", (UINT64)FileSize, (UINT64)HdrOff, (UINT64)KernelSize, (UINT64)Pages);
  
  EFI_PHYSICAL_ADDRESS KernelAddress = 0x2000000;

  Status = gBS->AllocatePages(
                  AllocateAddress,
                  EfiLoaderCode,
                  Pages,
                  &KernelAddress
                  );
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR,
           "AllocatePages for kernel at 0x2000000 failed: %r\n", Status));
    DEBUG((DEBUG_ERROR,
           "Kernel must be linked/loaded at 0x2000000 for this build.\n"));
    return Status;
  }

  CopyMem((VOID *)(UINTN)KernelAddress, (UINT8 *)FileBuffer + HdrOff, KernelSize);

  VOID *KernelStart = FindKernelEntryPointFromHeader((VOID *)(UINTN)KernelAddress);
  if (!KernelStart) {
    DEBUG((DEBUG_ERROR, "Entry point tag (type 9) not found in Multiboot2 header\n"));
    return EFI_COMPROMISED_DATA;
  }

  UINTN InfoSize =
      8 +
      MB2_ALIGN8(sizeof(MB2_INFO_TAG_FRAMEBUFFER)) +
      MB2_ALIGN8(sizeof(MB2_INFO_TAG_EFI64)) +
      MB2_ALIGN8(sizeof(MB2_INFO_TAG_EFI_BS)) +
      MB2_ALIGN8(sizeof(MB2_INFO_TAG));

  EFI_PHYSICAL_ADDRESS BootInfoAddr = 0xFFFFFFFF;
  UINTN BootInfoPages = (InfoSize + 0xFFF) / 0x1000;

  Status = gBS->AllocatePages(
                  AllocateMaxAddress,
                  EfiLoaderData,
                  BootInfoPages,
                  &BootInfoAddr
                  );
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR, "AllocatePages for boot info failed: %r\n", Status));
    return Status;
  }

  UINT8 *BI = (UINT8 *)(UINTN)BootInfoAddr;
  ZeroMem(BI, BootInfoPages * 0x1000);

  *(UINT32 *)(BI + 0) = (UINT32)InfoSize;
  *(UINT32 *)(BI + 4) = 0;

  UINTN Off = 8;

  MB2_INFO_TAG_FRAMEBUFFER *Fb = (MB2_INFO_TAG_FRAMEBUFFER *)(BI + Off);
  Status = FillFramebufferTag(Fb);
  if (EFI_ERROR(Status)) return Status;
  Off += MB2_ALIGN8(Fb->Size);

  MB2_INFO_TAG_EFI64 *Efi = (MB2_INFO_TAG_EFI64 *)(BI + Off);
  ZeroMem(Efi, sizeof(*Efi));
  Efi->Type = MB2_INFO_TAG_TYPE_EFI64_SYSTEM_TABLE;
  Efi->Size = sizeof(MB2_INFO_TAG_EFI64);
  Efi->EfiSystemTable = (UINT64)(UINTN)SystemTable;
  Off += MB2_ALIGN8(Efi->Size);

  MB2_INFO_TAG_EFI_BS *EfiBs = (MB2_INFO_TAG_EFI_BS *)(BI + Off);
  EfiBs->Type = MB2_INFO_TAG_TYPE_EFI_BS;
  EfiBs->Size = 8;
  Off += MB2_ALIGN8(EfiBs->Size);

  MB2_INFO_TAG *End = (MB2_INFO_TAG *)(BI + Off);
  End->Type = MB2_INFO_TAG_TYPE_END;
  End->Size = 8;
  Off += MB2_ALIGN8(End->Size);

  if (Off != InfoSize) {
    DEBUG((DEBUG_ERROR, "BootInfo size mismatch\n"));
    return EFI_COMPROMISED_DATA;
  }

  DEBUG((DEBUG_INFO, "KernelAddress=%p KernelStart=%p BootInfo=%p Size=%lu\n",
         (VOID *)(UINTN)KernelAddress, KernelStart, (VOID *)(UINTN)BootInfoAddr, InfoSize));

  JumpToUefiKernel(KernelStart, (VOID *)(UINTN)BootInfoAddr);

  return EFI_SUCCESS;
}

