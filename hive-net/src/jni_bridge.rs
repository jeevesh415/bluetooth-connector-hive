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
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativePollScreenRequest(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = net()
        .ok()
        .and_then(|net| net.poll_screen_request())
        .unwrap_or_default();
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativePushScreenFrame(
    env: JNIEnv,
    _class: JClass,
    jpeg: jni::objects::JByteArray,
) -> jni::sys::jboolean {
    let Ok(bytes) = env.convert_byte_array(jpeg) else {
        return 0;
    };
    match net().and_then(|net| net.push_screen_frame(&bytes)) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeOpenTerminal(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
) -> jstring {
    let id = jstr(&mut env, peer_id);
    let text = net()
        .and_then(|net| net.open_terminal(&id))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeTerminalWrite(
    env: JNIEnv,
    _class: JClass,
    data: jni::objects::JByteArray,
) -> jni::sys::jboolean {
    let Ok(bytes) = env.convert_byte_array(data) else {
        return 0;
    };
    match net().and_then(|net| net.terminal_write(&bytes)) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeTerminalRead(
    env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    let bytes = net()
        .ok()
        .and_then(|net| net.terminal_read())
        .unwrap_or_default();
    env.byte_array_from_slice(&bytes)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut())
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

fn jstr(env: &mut JNIEnv, value: JString) -> String {
    env.get_string(&value).map(|s| s.into()).unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHivePublicKey(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
    salt_hex: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let salt = hive_core::hive_auth::unhex(&jstr(&mut env, salt_hex)).unwrap_or_default();
    let text = hive_core::hive_auth::controller_public_key(&code, &salt)
        .map(|pk| hive_core::hive_auth::hex(&pk))
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveSign(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
    salt_hex: JString,
    nonce_hex: JString,
    node_id: JString,
    controller_id: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let salt = hive_core::hive_auth::unhex(&jstr(&mut env, salt_hex)).unwrap_or_default();
    let nonce = hive_core::hive_auth::unhex(&jstr(&mut env, nonce_hex)).unwrap_or_default();
    let node_id = jstr(&mut env, node_id);
    let controller_id = jstr(&mut env, controller_id);
    let text = hive_core::hive_auth::sign_challenge(&code, &salt, &nonce, &node_id, &controller_id)
        .map(|sig| hive_core::hive_auth::hex(&sig))
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveVerify(
    mut env: JNIEnv,
    _class: JClass,
    public_hex: JString,
    signature_hex: JString,
    nonce_hex: JString,
    node_id: JString,
    controller_id: JString,
) -> jint {
    let public_key = hive_core::hive_auth::unhex(&jstr(&mut env, public_hex)).unwrap_or_default();
    let signature = hive_core::hive_auth::unhex(&jstr(&mut env, signature_hex)).unwrap_or_default();
    let nonce = hive_core::hive_auth::unhex(&jstr(&mut env, nonce_hex)).unwrap_or_default();
    let node_id = jstr(&mut env, node_id);
    let controller_id = jstr(&mut env, controller_id);
    if hive_core::hive_auth::verify_challenge(&public_key, &signature, &nonce, &node_id, &controller_id)
    {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveBootstrapTopic(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let text = hive_core::hive_auth::bootstrap_topic(&code).unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveDiscoveryTopic(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
    salt_hex: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let salt = hive_core::hive_auth::unhex(&jstr(&mut env, salt_hex)).unwrap_or_default();
    let text = hive_core::hive_auth::discovery_topic(&code, &salt)
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHivePublishPresence(
    mut env: JNIEnv,
    _class: JClass,
    topic: JString,
    endpoint_id: JString,
    name: JString,
    kind: JString,
    salt_hex: JString,
    public_hex: JString,
    caps: JString,
) -> jstring {
    let presence = crate::HivePresence {
        endpoint_id: jstr(&mut env, endpoint_id),
        name: jstr(&mut env, name),
        kind: jstr(&mut env, kind),
        salt_hex: jstr(&mut env, salt_hex),
        public_key_hex: jstr(&mut env, public_hex),
        caps: jstr(&mut env, caps),
    };
    let topic = jstr(&mut env, topic);
    let text = crate::publish_presence(&topic, &presence)
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveDiscoverySeed(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
    salt_hex: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let salt = hive_core::hive_auth::unhex(&jstr(&mut env, salt_hex)).unwrap_or_default();
    let text = hive_core::hive_auth::discovery_seed(&code, &salt)
        .map(|seed| hive_core::hive_auth::hex(&seed))
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveBootstrapSeed(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let text = hive_core::hive_auth::bootstrap_seed(&code)
        .map(|seed| hive_core::hive_auth::hex(&seed))
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHivePollPresence(
    mut env: JNIEnv,
    _class: JClass,
    topic: JString,
) -> jstring {
    let topic = jstr(&mut env, topic);
    let text = match crate::poll_presence(&topic) {
        Ok(items) => items
            .iter()
            .map(|item| {
                format!(
                    "{}|{}|{}|{}|{}|{}",
                    item.endpoint_id, item.name, item.kind, item.salt_hex, item.public_key_hex, item.caps
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Err(err) => format!("ERR:{err}"),
    };
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveCacheController(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
    salt_hex: JString,
) -> jstring {
    let code = jstr(&mut env, code);
    let salt = jstr(&mut env, salt_hex);
    let text = net()
        .and_then(|net| net.cache_controller(&code, &salt))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveSetPublic(
    mut env: JNIEnv,
    _class: JClass,
    public_hex: JString,
) -> jstring {
    let public_hex = jstr(&mut env, public_hex);
    let text = net()
        .and_then(|net| net.set_hive_public_key(&public_hex))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveProve(
    mut env: JNIEnv,
    _class: JClass,
    peer_id: JString,
) -> jstring {
    let peer_id = jstr(&mut env, peer_id);
    let text = net()
        .and_then(|net| net.prove_peer(&peer_id))
        .map(|_| "ok".to_string())
        .unwrap_or_else(|err| format!("ERR:{err}"));
    jstring_or_err(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_internet_HiveNetBridge_nativeHiveClearController(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(net) = net() {
        net.clear_controller();
    }
}
