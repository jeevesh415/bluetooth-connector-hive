//! JNI exports for Android. The Java side loads `libhive_net.so`.

use std::path::PathBuf;
use std::sync::Mutex;

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jstring};
use jni::JNIEnv;

use crate::HiveNet;

static NET: Mutex<Option<HiveNet>> = Mutex::new(None);

fn net() -> Result<std::sync::MutexGuard<'static, Option<HiveNet>>, String> {
    NET.lock().map_err(|_| "hive-net lock poisoned".into())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    secret_path: JString,
) -> jstring {
    let path: String = env.get_string(&secret_path).map(|s| s.into()).unwrap_or_default();
    let result = HiveNet::start(PathBuf::from(path).as_path()).and_then(|started| {
        let id = started.endpoint_id();
        *net()? = Some(started);
        Ok(id)
    });
    match result {
        Ok(id) => env.new_string(id).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(err) => env.new_string(format!("ERR:{err}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeAllow(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
) {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    if let Ok(guard) = net() {
        if let Some(net) = guard.as_ref() {
            net.allow_peer(&id);
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeSendControl(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    payload: JByteArray,
) -> jbyteArray {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    let bytes = env.convert_byte_array(payload).unwrap_or_default();
    let reply = net()
        .ok()
        .and_then(|guard| guard.as_ref().map(|net| net.send_control(&id, &bytes)))
        .unwrap_or_else(|| Err("hive-net not started".into()));
    let out = reply.unwrap_or_else(|err| format!("ERR:{err}").into_bytes());
    env.byte_array_from_slice(&out)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut())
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
    let result = net().and_then(|guard| {
        let net = guard.as_ref().ok_or("hive-net not started")?;
        crate::publish_pairing(&crate::PairingOffer {
            code,
            endpoint_id: net.endpoint_id(),
            name,
        })?;
        Ok("ok".to_string())
    });
    let text = result.unwrap_or_else(|err| format!("ERR:{err}"));
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeOpenPairing(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(guard) = net() {
        if let Some(net) = guard.as_ref() {
            net.open_pairing();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativePollPairRequest(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = net()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|net| net.poll_pair_request()))
        .unwrap_or_default();
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeConfirmPair(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    accept: jni::sys::jboolean,
) {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    if let Ok(guard) = net() {
        if let Some(net) = guard.as_ref() {
            net.confirm_pair(&id, accept != 0);
        }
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
        .ok()
        .and_then(|guard| guard.as_ref().map(|net| net.request_pair(&id, &name)))
        .unwrap_or_else(|| Err("hive-net not started".into()))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeSendFile(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
    name: JString,
    payload: JByteArray,
) -> jstring {
    let id: String = env.get_string(&peer_id).map(|s| s.into()).unwrap_or_default();
    let name: String = env.get_string(&name).map(|s| s.into()).unwrap_or_default();
    let bytes = env.convert_byte_array(payload).unwrap_or_default();
    let text = net()
        .ok()
        .and_then(|guard| guard.as_ref().map(|net| net.send_file(&id, &name, &bytes)))
        .unwrap_or_else(|| Err("hive-net not started".into()))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeLatestScreen(
    env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    let bytes = net()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|net| net.latest_screen_frame()))
        .unwrap_or_default();
    env.byte_array_from_slice(&bytes)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeResolvePairing(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
) -> jstring {
    let code: String = env.get_string(&code).map(|s| s.into()).unwrap_or_default();
    let text = match crate::resolve_pairing(&code) {
        Ok(offer) => format!("{}|{}", offer.endpoint_id, offer.name),
        Err(err) => format!("ERR:{err}"),
    };
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}
