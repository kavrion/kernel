//! Shared fake-user window and ioctl helpers for DRM host tests.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_gfx::drm::*;

use super::super::super::backend::DrmBackend;
use super::super::super::file::DrmFile;
use super::super::dispatch_with;
use super::super::user::{UserCopy, Wire};

pub(super) const FAKE_BASE: u64 = 0x1000_0000;
const FAKE_LEN: usize = 8192;

pub(super) struct FakeUser {
    pub(super) bytes: Vec<u8>,
}

impl FakeUser {
    pub(super) fn new() -> Self {
        Self {
            bytes: vec![0u8; FAKE_LEN],
        }
    }
    pub(super) fn ptr(&self, offset: usize) -> u64 {
        FAKE_BASE + offset as u64
    }
    pub(super) fn write_struct<T: Wire>(&mut self, offset: usize, value: T) {
        let mut buf = [0u8; 128];
        assert!(T::SIZE <= buf.len());
        value.encode(&mut buf[..T::SIZE]);
        self.bytes[offset..offset + T::SIZE].copy_from_slice(&buf[..T::SIZE]);
    }
    pub(super) fn read_struct<T: Wire>(&self, offset: usize) -> T {
        T::decode(&self.bytes[offset..offset + T::SIZE])
    }
    pub(super) fn write_bytes(&mut self, offset: usize, data: &[u8]) {
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }
    pub(super) fn read_bytes(&self, offset: usize, len: usize) -> Vec<u8> {
        self.bytes[offset..offset + len].to_vec()
    }
    pub(super) fn write_u32s(&mut self, offset: usize, values: &[u32]) {
        for (index, value) in values.iter().enumerate() {
            self.bytes[offset + index * 4..offset + index * 4 + 4]
                .copy_from_slice(&value.to_le_bytes());
        }
    }
    pub(super) fn write_u64s(&mut self, offset: usize, values: &[u64]) {
        for (index, value) in values.iter().enumerate() {
            self.bytes[offset + index * 8..offset + index * 8 + 8]
                .copy_from_slice(&value.to_le_bytes());
        }
    }
    pub(super) fn read_u32s(&self, offset: usize, count: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            let start = offset + index * 4;
            out.push(u32::from_le_bytes(
                self.bytes[start..start + 4].try_into().unwrap(),
            ));
        }
        out
    }
    pub(super) fn read_u64s(&self, offset: usize, count: usize) -> Vec<u64> {
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            let start = offset + index * 8;
            out.push(u64::from_le_bytes(
                self.bytes[start..start + 8].try_into().unwrap(),
            ));
        }
        out
    }
}

impl UserCopy for FakeUser {
    fn copy_in(&mut self, ptr: u64, out: &mut [u8]) -> Result<(), Errno> {
        if out.is_empty() {
            return Ok(());
        }
        let start = ptr.checked_sub(FAKE_BASE).ok_or(Errno::EFAULT)? as usize;
        let end = start.checked_add(out.len()).ok_or(Errno::EFAULT)?;
        if ptr < FAKE_BASE || end > self.bytes.len() {
            return Err(Errno::EFAULT);
        }
        out.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }
    fn copy_out(&mut self, ptr: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let start = ptr.checked_sub(FAKE_BASE).ok_or(Errno::EFAULT)? as usize;
        let end = start.checked_add(data.len()).ok_or(Errno::EFAULT)?;
        if ptr < FAKE_BASE || end > self.bytes.len() {
            return Err(Errno::EFAULT);
        }
        self.bytes[start..end].copy_from_slice(data);
        Ok(())
    }
}

pub(super) fn file() -> DrmFile {
    DrmFile::new(Arc::new(DrmBackend::new()))
}

pub(super) fn create_dumb(file: &DrmFile, width: u32, height: u32) -> DumbBuffer {
    let mut user = FakeUser::new();
    user.write_struct(0, DumbBuffer::new(width, height, 32));
    let arg = user.ptr(0);
    dispatch_with(file, DRM_IOCTL_MODE_CREATE_DUMB, arg, &mut user).unwrap();
    user.read_struct::<DumbBuffer>(0)
}

pub(super) fn add_fb2(file: &DrmFile, dumb: &DumbBuffer) -> u32 {
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmModeFbCmd2 {
            width: dumb.width,
            height: dumb.height,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..DrmModeFbCmd2::default()
        },
    );
    let arg = user.ptr(0);
    dispatch_with(file, DRM_IOCTL_MODE_ADDFB2, arg, &mut user).unwrap();
    user.read_struct::<DrmModeFbCmd2>(0).fb_id
}

pub(super) fn create_mode_blob(file: &DrmFile, mode: &DrmModeModeInfo) -> u32 {
    let mut user = FakeUser::new();
    let bytes = crate::drm::props::encode_mode_info(mode);
    user.write_bytes(1024, &bytes);
    let data = user.ptr(1024);
    user.write_struct(
        0,
        DrmModeCreateBlob {
            data,
            length: bytes.len() as u32,
            blob_id: 0,
        },
    );
    let arg = user.ptr(0);
    dispatch_with(file, DRM_IOCTL_MODE_CREATEPROPBLOB, arg, &mut user).unwrap();
    user.read_struct::<DrmModeCreateBlob>(0).blob_id
}

pub(super) fn object_properties(
    file: &DrmFile,
    obj_id: u32,
    obj_type: u32,
) -> (Vec<u32>, Vec<u64>, u32) {
    let mut user = FakeUser::new();
    let props = user.ptr(256);
    let values = user.ptr(512);
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            props_ptr: 0,
            prop_values_ptr: 0,
            count_props: 0,
            obj_id,
            obj_type,
            pad: 0,
        },
    );
    let arg = user.ptr(0);
    dispatch_with(file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user).unwrap();
    let total = user.read_struct::<DrmModeObjGetProperties>(0).count_props;
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            props_ptr: props,
            prop_values_ptr: values,
            count_props: total,
            obj_id,
            obj_type,
            pad: 0,
        },
    );
    dispatch_with(file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user).unwrap();
    (
        user.read_u32s(256, total as usize),
        user.read_u64s(512, total as usize),
        total,
    )
}

pub(super) fn property_value(file: &DrmFile, obj_id: u32, obj_type: u32, prop_id: u32) -> u64 {
    let (ids, values, _) = object_properties(file, obj_id, obj_type);
    let index = ids.iter().position(|id| *id == prop_id).unwrap();
    values[index]
}
