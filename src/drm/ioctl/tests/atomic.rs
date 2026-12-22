//! Host tests for `DRM_IOCTL_MODE_ATOMIC` parsing, validation and state.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::*;

use crate::drm::backend::DrmBackend;
use crate::drm::props::{
    PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W, PROP_FB_ID,
    PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W,
};

use super::super::dispatch_with;
use super::support::*;
use crate::drm::file::DrmFile;

struct AtomicBuilder {
    user: FakeUser,
    objs: Vec<u32>,
    counts: Vec<u32>,
    props: Vec<u32>,
    values: Vec<u64>,
}

impl AtomicBuilder {
    fn new() -> Self {
        Self {
            user: FakeUser::new(),
            objs: Vec::new(),
            counts: Vec::new(),
            props: Vec::new(),
            values: Vec::new(),
        }
    }

    fn object(&mut self, obj_id: u32, props: &[(u32, u64)]) -> &mut Self {
        self.objs.push(obj_id);
        self.counts.push(props.len() as u32);
        for (prop, value) in props {
            self.props.push(*prop);
            self.values.push(*value);
        }
        self
    }

    fn call(
        &mut self,
        file: &DrmFile,
        flags: u32,
        user_data: u64,
        reserved: u64,
    ) -> KernelResult<i64> {
        let objs_ptr = self.user.ptr(256);
        let counts_ptr = self.user.ptr(512);
        let props_ptr = self.user.ptr(768);
        let values_ptr = self.user.ptr(1024);
        self.user.write_u32s(256, &self.objs);
        self.user.write_u32s(512, &self.counts);
        self.user.write_u32s(768, &self.props);
        self.user.write_u64s(1024, &self.values);
        self.user.write_struct(
            0,
            DrmModeAtomic {
                flags,
                count_objs: self.objs.len() as u32,
                objs_ptr,
                count_props_ptr: counts_ptr,
                props_ptr,
                prop_values_ptr: values_ptr,
                reserved,
                user_data,
            },
        );
        let arg = self.user.ptr(0);
        dispatch_with(file, DRM_IOCTL_MODE_ATOMIC, arg, &mut self.user)
    }
}

fn enable_atomic(file: &DrmFile) {
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmSetClientCap {
            capability: DRM_CLIENT_CAP_ATOMIC,
            value: 1,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(file, DRM_IOCTL_SET_CLIENT_CAP, arg, &mut user),
        Ok(0)
    );
}

fn crtc_state(file: &DrmFile) -> DrmModeCrtc {
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmModeCrtc {
            crtc_id: MOCK_CRTC_ID,
            ..Default::default()
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(file, DRM_IOCTL_MODE_GETCRTC, arg, &mut user),
        Ok(0)
    );
    user.read_struct::<DrmModeCrtc>(0)
}

fn plane_fb(file: &DrmFile) -> u64 {
    let mut user = FakeUser::new();
    let props_ptr = user.ptr(256);
    let values_ptr = user.ptr(512);
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            props_ptr,
            prop_values_ptr: values_ptr,
            count_props: 11,
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            pad: 0,
        },
    );
    let arg = user.ptr(0);
    dispatch_with(file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user).unwrap();
    let ids = user.read_u32s(256, 11);
    let values = user.read_u64s(512, 11);
    let index = ids.iter().position(|id| *id == PROP_FB_ID).unwrap();
    values[index]
}

fn connector_prop(file: &DrmFile, prop_id: u32) -> u64 {
    let mut user = FakeUser::new();
    let props_ptr = user.ptr(256);
    let values_ptr = user.ptr(512);
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            props_ptr,
            prop_values_ptr: values_ptr,
            count_props: 2,
            obj_id: MOCK_CONNECTOR_ID,
            obj_type: DRM_MODE_OBJECT_CONNECTOR,
            pad: 0,
        },
    );
    let arg = user.ptr(0);
    dispatch_with(file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user).unwrap();
    let ids = user.read_u32s(256, 2);
    let values = user.read_u64s(512, 2);
    let index = ids.iter().position(|id| *id == prop_id).unwrap();
    values[index]
}

#[test]
fn atomic_requires_client_cap_and_valid_flags() {
    let file = file();
    let mut builder = AtomicBuilder::new();
    builder.object(MOCK_CRTC_ID, &[(PROP_ACTIVE, 0)]);
    assert_eq!(
        builder.call(&file, 0, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    enable_atomic(&file);
    assert_eq!(
        builder.call(&file, 0, 0, 1),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        builder.call(&file, 0x8000, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        builder.call(&file, DRM_MODE_PAGE_FLIP_ASYNC, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn atomic_activates_flips_and_disables_with_events() {
    let file = file();
    let dumb = create_dumb(&file, 64, 64);
    let fb = add_fb2(&file, &dumb);
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let blob = create_mode_blob(&file, &mode);
    enable_atomic(&file);

    let mut builder = AtomicBuilder::new();
    builder
        .object(
            MOCK_CRTC_ID,
            &[(PROP_ACTIVE, 1), (PROP_MODE_ID, u64::from(blob))],
        )
        .object(
            MOCK_CONNECTOR_ID,
            &[(PROP_CRTC_ID, u64::from(MOCK_CRTC_ID))],
        )
        .object(
            PRIMARY_PLANE_ID,
            &[
                (PROP_CRTC_ID, u64::from(MOCK_CRTC_ID)),
                (PROP_FB_ID, u64::from(fb)),
                (PROP_CRTC_W, 64),
                (PROP_CRTC_H, 64),
                (PROP_SRC_W, 64 << 16),
                (PROP_SRC_H, 64 << 16),
            ],
        );

    // TEST_ONLY validates without applying or emitting events.
    assert_eq!(builder.call(&file, DRM_MODE_ATOMIC_TEST_ONLY, 0, 0), Ok(0));
    assert_eq!(crtc_state(&file).mode_valid, 0);
    assert_eq!(file.poll_events(0x0001), 0);

    // Invalid scaled geometry fails atomically and leaves state untouched.
    let mut bad = AtomicBuilder::new();
    bad.object(
        MOCK_CRTC_ID,
        &[(PROP_ACTIVE, 1), (PROP_MODE_ID, u64::from(blob))],
    )
    .object(
        MOCK_CONNECTOR_ID,
        &[(PROP_CRTC_ID, u64::from(MOCK_CRTC_ID))],
    )
    .object(
        PRIMARY_PLANE_ID,
        &[
            (PROP_CRTC_ID, u64::from(MOCK_CRTC_ID)),
            (PROP_FB_ID, u64::from(fb)),
            (PROP_CRTC_W, 32),
            (PROP_CRTC_H, 64),
            (PROP_SRC_W, 64 << 16),
            (PROP_SRC_H, 64 << 16),
        ],
    );
    assert_eq!(
        bad.call(&file, DRM_MODE_ATOMIC_ALLOW_MODESET, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(crtc_state(&file).mode_valid, 0);

    // Actual commit with flip event.
    assert_eq!(
        builder.call(
            &file,
            DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
            0xabc,
            0,
        ),
        Ok(0)
    );
    let crtc = crtc_state(&file);
    assert_eq!(crtc.fb_id, fb);
    assert_eq!(crtc.mode_valid, 1);
    assert_eq!(crtc.mode.geometry(), (64, 64, 60));
    assert_eq!(plane_fb(&file), u64::from(fb));
    assert_eq!(connector_prop(&file, PROP_CRTC_ID), u64::from(MOCK_CRTC_ID));
    let mut events = [0u8; 32];
    assert_eq!(file.read_events(&mut events).unwrap(), 32);
    assert_eq!(
        u32::from_le_bytes(events[0..4].try_into().unwrap()),
        DRM_EVENT_FLIP_COMPLETE
    );
    assert_eq!(u64::from_le_bytes(events[8..16].try_into().unwrap()), 0xabc);

    // Atomic plane flip to a second framebuffer.
    let dumb2 = create_dumb(&file, 64, 64);
    let fb2 = add_fb2(&file, &dumb2);
    let mut flip = AtomicBuilder::new();
    flip.object(PRIMARY_PLANE_ID, &[(PROP_FB_ID, u64::from(fb2))]);
    assert_eq!(flip.call(&file, DRM_MODE_PAGE_FLIP_EVENT, 0x77, 0), Ok(0));
    assert_eq!(crtc_state(&file).fb_id, fb2);
    assert_eq!(plane_fb(&file), u64::from(fb2));
    assert_eq!(file.read_events(&mut events).unwrap(), 32);
    assert_eq!(u64::from_le_bytes(events[8..16].try_into().unwrap()), 0x77);

    // Disable: only ACTIVE=0 is needed; plane/connector clear coherently.
    let mut disable = AtomicBuilder::new();
    disable.object(MOCK_CRTC_ID, &[(PROP_ACTIVE, 0)]);
    assert_eq!(disable.call(&file, 0, 0, 0), Ok(0));
    let crtc = crtc_state(&file);
    assert_eq!(crtc.fb_id, 0);
    assert_eq!(crtc.mode_valid, 0);
    assert_eq!(plane_fb(&file), 0);
    assert_eq!(connector_prop(&file, PROP_CRTC_ID), 0);
}

#[test]
fn atomic_rejects_foreign_framebuffers_and_oversized_requests() {
    let backend = Arc::new(DrmBackend::new());
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend);
    let dumb = create_dumb(&first, 64, 64);
    let fb = add_fb2(&first, &dumb);
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let blob = create_mode_blob(&first, &mode);
    enable_atomic(&second);
    // second is not master; give it master after dropping first.
    let mut user = FakeUser::new();
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );

    let mut builder = AtomicBuilder::new();
    builder
        .object(
            MOCK_CRTC_ID,
            &[(PROP_ACTIVE, 1), (PROP_MODE_ID, u64::from(blob))],
        )
        .object(
            MOCK_CONNECTOR_ID,
            &[(PROP_CRTC_ID, u64::from(MOCK_CRTC_ID))],
        )
        .object(
            PRIMARY_PLANE_ID,
            &[
                (PROP_CRTC_ID, u64::from(MOCK_CRTC_ID)),
                (PROP_FB_ID, u64::from(fb)),
            ],
        );
    assert_eq!(
        builder.call(&second, DRM_MODE_ATOMIC_ALLOW_MODESET, 0, 0),
        Err(KernelError::Abi(Errno::ENOENT))
    );

    // Too many objects/properties are rejected before touching state.
    let mut huge = AtomicBuilder::new();
    for _ in 0..33 {
        huge.object(MOCK_CRTC_ID, &[]);
    }
    assert_eq!(
        huge.call(&second, 0, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    let mut many = AtomicBuilder::new();
    let props: alloc::vec::Vec<(u32, u64)> = (0..129).map(|_| (PROP_ACTIVE, 0)).collect();
    many.object(MOCK_CRTC_ID, &props);
    assert_eq!(
        many.call(&second, 0, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // A new backend for the render file rejects modeset with EACCES.
    let backend = Arc::new(DrmBackend::new());
    let render = DrmFile::new_render(backend);
    let mut user = FakeUser::new();
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_MODE_ATOMIC, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );
}

#[test]
fn atomic_commits_queue_flip_events_without_pending_flip_errors() {
    let file = file();
    let first = create_dumb(&file, 64, 64);
    let fb_first = add_fb2(&file, &first);
    let second = create_dumb(&file, 64, 64);
    let fb_second = add_fb2(&file, &second);
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let blob = create_mode_blob(&file, &mode);
    enable_atomic(&file);

    let mut modeset = AtomicBuilder::new();
    modeset
        .object(
            MOCK_CRTC_ID,
            &[(PROP_ACTIVE, 1), (PROP_MODE_ID, u64::from(blob))],
        )
        .object(
            MOCK_CONNECTOR_ID,
            &[(PROP_CRTC_ID, u64::from(MOCK_CRTC_ID))],
        )
        .object(
            PRIMARY_PLANE_ID,
            &[
                (PROP_CRTC_ID, u64::from(MOCK_CRTC_ID)),
                (PROP_FB_ID, u64::from(fb_first)),
            ],
        );
    assert_eq!(
        modeset.call(
            &file,
            DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
            0x101,
            0,
        ),
        Ok(0)
    );

    // A nonblocking commit and a following blocking commit arrive while the
    // modeset flip event is still unread: both succeed and preserve FIFO
    // completion ordering.
    let mut second_commit = AtomicBuilder::new();
    second_commit.object(PRIMARY_PLANE_ID, &[(PROP_FB_ID, u64::from(fb_second))]);
    assert_eq!(
        second_commit.call(
            &file,
            DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT,
            0x102,
            0,
        ),
        Ok(0)
    );
    let mut third_commit = AtomicBuilder::new();
    third_commit.object(PRIMARY_PLANE_ID, &[(PROP_FB_ID, u64::from(fb_first))]);
    assert_eq!(
        third_commit.call(&file, DRM_MODE_PAGE_FLIP_EVENT, 0x103, 0),
        Ok(0)
    );

    assert_eq!(file.poll_events(0x0001), 0x0001);
    let mut events = [0u8; 96];
    let mut total = 0usize;
    while total < events.len() {
        match file.read_events(&mut events[total..]) {
            Ok(read) if read > 0 => total += read,
            _ => break,
        }
    }
    assert_eq!(total, 96);
    let expected = [0x101u64, 0x102, 0x103];
    let mut last_sequence = 0u32;
    for (index, cookie) in expected.into_iter().enumerate() {
        let offset = index * 32;
        assert_eq!(
            u32::from_le_bytes(events[offset..offset + 4].try_into().unwrap()),
            DRM_EVENT_FLIP_COMPLETE
        );
        assert_eq!(
            u64::from_le_bytes(events[offset + 8..offset + 16].try_into().unwrap()),
            cookie
        );
        let sequence = u32::from_le_bytes(events[offset + 24..offset + 28].try_into().unwrap());
        assert!(sequence > last_sequence);
        last_sequence = sequence;
    }
    assert_eq!(file.poll_events(0x0001), 0);

    // A TEST_ONLY commit never emits a completion event.
    let mut test_only = AtomicBuilder::new();
    test_only.object(PRIMARY_PLANE_ID, &[(PROP_FB_ID, u64::from(fb_second))]);
    assert_eq!(
        test_only.call(
            &file,
            DRM_MODE_ATOMIC_TEST_ONLY | DRM_MODE_PAGE_FLIP_EVENT,
            0x999,
            0,
        ),
        Ok(0)
    );
    assert_eq!(file.poll_events(0x0001), 0);
}
