//! JNI exports for Android. The Java side loads `libhive_net.so`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{jbyteArray, jint, jlong, jstring};
use jni::JNIEnv;

use crate::HiveNet;

static NET: Mutex<Option<Arc<HiveNet>>> = Mutex::new(None);

fn net() -> Result<Arc<HiveNet>, String> {
    let guard = NET.lock().map_err(|_| "hive-net lock poisoned")?;
    guard
        .as_ref()
        .cloned()
        .ok_or_else(|| "hive-net not started".into())
}

fn jstring_or_err(env: &mut JNIEnv, text: String) -> jstring {
    env.new_string(text)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[cfg(target_os = "android")]
fn install_android_context(env: &mut JNIEnv, context: JObject) {
    if let Ok(vm) = env.get_java_vm() {
        if let Ok(global) = env.new_global_ref(context) {
            unsafe {
                iroh::dns::install_android_jni_context(
                    vm.get_java_vm_pointer() as *mut std::ffi::c_void,
                    global.as_obj().as_raw() as *mut std::ffi::c_void,
                );
            }
            std::mem::forget(global);
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeInstallContext(
    mut env: JNIEnv,
    _class: JClass,
    context: JObject,
) {
    #[cfg(target_os = "android")]
    install_android_context(&mut env, context);
    #[cfg(not(target_os = "android"))]
    {
        let _ = (env, context);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    secret_path: JString,
    inbox_path: JString,
) -> jstring {
    let path: String = env
        .get_string(&secret_path)
        .map(|s| s.into())
        .unwrap_or_default();
    let inbox: String = env
        .get_string(&inbox_path)
        .map(|s| s.into())
        .unwrap_or_default();
    let inbox_path = if inbox.is_empty() {
        crate::inbox_dir()
    } else {
        PathBuf::from(inbox)
    };
    let result = HiveNet::start_with_dirs(
        PathBuf::from(path).as_path(),
        &inbox_path,
        &inbox_path,
    )
    .and_then(|started| {
        let id = started.endpoint_id();
        *NET.lock().map_err(|_| "hive-net lock poisoned")? = Some(Arc::new(started));
        Ok(id)
    });
    match result {
        Ok(id) => jstring_or_err(&mut env, id),
        Err(err) => jstring_or_err(&mut env, format!("ERR:{err}")),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeAllow(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
) {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    if let Ok(net) = net() {
        net.allow_peer(&id);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeOpenPairing(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(net) = net() {
        net.open_pairing();
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativePollPairRequest(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = net()
        .ok()
        .and_then(|net| net.poll_pair_request())
        .unwrap_or_default();
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeConfirmPair(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    accept: jni::sys::jboolean,
) {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    if let Ok(net) = net() {
        net.confirm_pair(&id, accept != 0);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeRequestPair(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    name: JString,
) -> jstring {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    let name: String = env.get_string(&name).map(|s| s.into()).unwrap_or_default();
    let text = net()
        .and_then(|net| net.request_pair(&id, &name))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativePublishPairing(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
    name: JString,
) -> jstring {
    let code: String = env.get_string(&code).map(|s| s.into()).unwrap_or_default();
    let name: String = env.get_string(&name).map(|s| s.into()).unwrap_or_default();
    let text = net()
        .and_then(|net| {
            crate::publish_pairing(&crate::PairingOffer {
                code,
                endpoint_id: net.endpoint_id(),
                name,
                kind: "phone".into(),
            })?;
            Ok("ok".to_string())
        })
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeResolvePairing(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
) -> jstring {
    let code: String = env.get_string(&code).map(|s| s.into()).unwrap_or_default();
    let text = match crate::resolve_pairing(&code) {
        Ok(offer) => format!("{}|{}|{}", offer.endpoint_id, offer.name, offer.kind),
        Err(err) => format!("ERR:{err}"),
    };
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeConnectControl(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
) -> jlong {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    net()
        .and_then(|net| net.connect_control(&id))
        .map(|session| session as jlong)
        .unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativePollIncomingSession(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = net()
        .ok()
        .and_then(|net| net.poll_incoming_session())
        .map(|session| format!("{}|{}", session.id, session.peer_id))
        .unwrap_or_default();
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeSessionRead(
    env: JNIEnv,
    _class: JClass,
    session_id: jlong,
    max: jint,
) -> jbyteArray {
    let bytes = net()
        .and_then(|net| net.session_read(session_id as u64, max.max(1) as usize))
        .unwrap_or_default();
    env.byte_array_from_slice(&bytes)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeSessionWrite(
    mut env: JNIEnv,
    _class: JClass,
    session_id: jlong,
    payload: JByteArray,
) -> jni::sys::jboolean {
    let bytes = env.convert_byte_array(payload).unwrap_or_default();
    let ok = net()
        .and_then(|net| net.session_write(session_id as u64, &bytes))
        .is_ok();
    ok as jni::sys::jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeSessionClose(
    _env: JNIEnv,
    _class: JClass,
    session_id: jlong,
) {
    if let Ok(net) = net() {
        net.session_close(session_id as u64);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeSendFilePath(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    path: JString,
    name: JString,
    offset: jlong,
    length: jlong,
) -> jstring {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    let path: String = env.get_string(&path).map(|s| s.into()).unwrap_or_default();
    let name: String = env.get_string(&name).map(|s| s.into()).unwrap_or_default();
    let length = if length < 0 { None } else { Some(length as u64) };
    let text = net()
        .and_then(|net| {
            net.send_file_range(&id, PathBuf::from(path).as_path(), &name, offset.max(0) as u64, length)
        })
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeRequestFile(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    name: JString,
    dest: JString,
) -> jstring {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    let name: String = env.get_string(&name).map(|s| s.into()).unwrap_or_default();
    let dest: String = env.get_string(&dest).map(|s| s.into()).unwrap_or_default();
    let text = net()
        .and_then(|net| net.request_file(&id, &name, PathBuf::from(dest).as_path()))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeFileProgress(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = net()
        .map(|net| {
            let p = net.file_progress();
            format!("{}|{}|{}|{}", p.name, p.done, p.total, p.error)
        })
        .unwrap_or_default();
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeStartScreen(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
) -> jstring {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    let text = net()
        .and_then(|net| net.start_screen_stream(&id))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeStopScreen(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(net) = net() {
        net.stop_screen_stream();
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeLatestScreen(
    env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    let bytes = net()
        .ok()
        .and_then(|net| net.latest_screen_frame())
        .unwrap_or_default();
    env.byte_array_from_slice(&bytes)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
