//go:build android

package main

/*
#include <jni.h>
#include <stdlib.h>

static const char* jni_get_utf(JNIEnv* env, jstring s) {
	return s ? (*env)->GetStringUTFChars(env, s, NULL) : NULL;
}
static void jni_rel_utf(JNIEnv* env, jstring s, const char* c) {
	if (s && c) (*env)->ReleaseStringUTFChars(env, s, c);
}
static jstring jni_new_utf(JNIEnv* env, const char* c) {
	return (*env)->NewStringUTF(env, c ? c : "");
}
*/
import "C"
import (
	"unsafe"

	"github.com/mamanga1/xionia-kernel/pkg/sdk"
)

//export Java_com_xionia_xionchat_XioniaNative_setDataDir
func Java_com_xionia_xionchat_XioniaNative_setDataDir(env *C.JNIEnv, cls C.jclass, pathJ C.jstring) {
	cs := C.jni_get_utf(env, pathJ)
	path := ""
	if cs != nil {
		path = C.GoString(cs)
		C.jni_rel_utf(env, pathJ, cs)
	}
	sdk.SetDataDir(path)
}

//export Java_com_xionia_xionchat_XioniaNative_connectFaro
func Java_com_xionia_xionchat_XioniaNative_connectFaro(env *C.JNIEnv, cls C.jclass, addrJ C.jstring) C.jstring {
	cs := C.jni_get_utf(env, addrJ)
	addr := ""
	if cs != nil {
		addr = C.GoString(cs)
		C.jni_rel_utf(env, addrJ, cs)
	}
	res := C.CString(sdk.ConnectFaro(addr))
	defer C.free(unsafe.Pointer(res))
	return C.jni_new_utf(env, res)
}

//export Java_com_xionia_xionchat_XioniaNative_wake
func Java_com_xionia_xionchat_XioniaNative_wake(env *C.JNIEnv, cls C.jclass) C.jstring {
	res := C.CString(sdk.Wake())
	defer C.free(unsafe.Pointer(res))
	return C.jni_new_utf(env, res)
}

//export Java_com_xionia_xionchat_XioniaNative_setUiForeground
func Java_com_xionia_xionchat_XioniaNative_setUiForeground(env *C.JNIEnv, cls C.jclass, fg C.jboolean) {
	sdk.SetUIForeground(fg != 0)
}

//export Java_com_xionia_xionchat_XioniaNative_waitAlertsJSON
func Java_com_xionia_xionchat_XioniaNative_waitAlertsJSON(env *C.JNIEnv, cls C.jclass, timeoutMs C.jint) C.jstring {
	res := C.CString(sdk.WaitAlertsJSON(int(timeoutMs)))
	defer C.free(unsafe.Pointer(res))
	return C.jni_new_utf(env, res)
}

//export Java_com_xionia_xionchat_XioniaNative_notifyWake
func Java_com_xionia_xionchat_XioniaNative_notifyWake(env *C.JNIEnv, cls C.jclass) {
	sdk.NotifyAlertsWake()
}

//export Java_com_xionia_xionchat_XioniaNative_voipReject
func Java_com_xionia_xionchat_XioniaNative_voipReject(env *C.JNIEnv, cls C.jclass) C.jstring {
	res := C.CString(sdk.VoIPReject())
	defer C.free(unsafe.Pointer(res))
	return C.jni_new_utf(env, res)
}
