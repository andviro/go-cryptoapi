package csp

/*
#include "common.h"

extern CMSG_STREAM_INFO *mkStreamInfo(int64_t pvArg);
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"unsafe"
)

type Decryptor struct {
	hMsg           C.HCRYPTMSG
	w              io.Writer
	callbackID     int64
	maxHeaderSize  int
	lastError      error
	decrypting     bool
	finalized      bool
	store          CertStore
	envelopeAlgo   string
	headerConsumed int
}

// OpenToDecrypt creates new Msg in decrypt mode. Maximum header size, if
// non-zero, limits size of data read from message until envelope recipient
// info is available.
func OpenToDecrypt(dest io.Writer, store CertStore, maxHeaderSize int) (msg *Decryptor, rErr error) {
	res := new(Decryptor)
	res.maxHeaderSize = maxHeaderSize
	res.store = store
	res.w = dest
	res.callbackID = registerCallback(res.onWrite)
	si := C.mkStreamInfo(C.int64_t(res.callbackID))
	defer C.free(unsafe.Pointer(si))
	if err := expectError(func() bool {
		res.hMsg = C.CryptMsgOpenToDecode(
			C.MY_ENC_TYPE, // encoding type
			0,             // flags
			0,             // message type (get from message)
			0,             // default cryptographic provider
			nil,           // recipient information
			si,            // stream info
		)
		return res.hMsg != nil
	}, "opening message for decrypting"); err != nil {
		unregisterCallback(res.callbackID)
		return nil, err
	}
	return res, nil
}

// Write encodes provided bytes into message output data stream
func (msg *Decryptor) Write(buf []byte) (int, error) {
	err := expectError(func() bool {
		return msg.update(buf, len(buf), msg.lastError != nil)
	}, "updating message body while writing")
	if err != nil {
		return 0, err
	}
	if msg.decrypting {
		return len(buf), msg.lastError
	}
	msg.envelopeAlgo, err = msg.GetEnvelopeAlgorithmID()
	if errors.Is(err, ErrStreamNotReady) {
		if msg.headerConsumed += len(buf); msg.headerConsumed > msg.maxHeaderSize {
			return 0, fmt.Errorf("cryptographic message header not found after %d bytes consumed", msg.headerConsumed)
		}
		return len(buf), msg.lastError
	} else if err != nil {
		return 0, err
	}
	cbData := C.DWORD(C.sizeof_DWORD)
	var numRecipients C.DWORD
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_RECIPIENT_COUNT_PARAM, 0, unsafe.Pointer(&numRecipients), &cbData) != 0
	}, ""); err != nil {
		return 0, err
	}
	for i := 0; i < int(numRecipients); i++ {
		cert, err := msg.getRecipientCert(i, msg.store)
		if err != nil {
			return 0, err
		} else if cert == nil {
			continue
		}
		ctx, err := cert.Context()
		if err != nil {
			return 0, err
		}
		msg.decrypting = true
		return msg.proceed(i, len(buf), ctx)
	}
	return 0, errors.New("no recipients found")
}

func (msg *Decryptor) proceed(i int, n int, ctx Ctx) (int, error) {
	var decrPara C.CMSG_CTRL_DECRYPT_PARA
	decrPara.cbSize = C.sizeof_CMSG_CTRL_DECRYPT_PARA
	decrPara.hCryptProv = ctx.hProv
	decrPara.dwKeySpec = C.AT_KEYEXCHANGE
	decrPara.dwRecipientIndex = C.DWORD(i)
	if err := expectError(func() bool {
		return C.CryptMsgControl(msg.hMsg, 0, C.CMSG_CTRL_DECRYPT, unsafe.Pointer(&decrPara)) != 0
	}, "setting decrypt parameter"); err != nil {
		return 0, err
	}
	return n, msg.lastError
}

func (msg *Decryptor) getRecipientCert(i int, store CertStore) (*Cert, error) {
	var cbData C.DWORD
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_RECIPIENT_INFO_PARAM, C.DWORD(i), nil, &cbData) != 0
	}, "acquiring message recipient info length"); err != nil {
		return nil, err
	}
	recipientInfo := C.malloc(C.size_t(cbData))
	defer C.free(recipientInfo)
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_RECIPIENT_INFO_PARAM, C.DWORD(i), recipientInfo, &cbData) != 0
	}, "acquiring message recipient info"); err != nil {
		return nil, err
	}
	res := &Cert{}
	err := expectErrorf(func() bool {
		res.pCert = C.CertGetSubjectCertificateFromStore(store.hStore, C.MY_ENC_TYPE, C.PCERT_INFO(recipientInfo))
		return res.pCert != nil
	}, "getting %d-th recipient certificate from store", i)
	if errors.Is(err, ErrCryptNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return res, nil
}

func (msg *Decryptor) flush() error {
	if msg.w != nil && !msg.finalized {
		return expectError(func() bool {
			return msg.update([]byte{0}, 0, true)
		}, "Error flushing message")
	}
	return nil
}

// Close releases the internal message handle and removes the stream callback.
func (msg *Decryptor) Close() error {
	res := msg.flush()
	if err := expectError(func() bool {
		return msg.hMsg == nil || C.CryptMsgClose(msg.hMsg) != 0
	}, "closing message"); err != nil {
		res = errors.Join(res, err)
	}
	unregisterCallback(msg.callbackID)
	return res
}

func (msg *Decryptor) onWrite(pbData *C.BYTE, cbData C.DWORD, fFinal bool) bool {
	if _, err := msg.w.Write(C.GoBytes(unsafe.Pointer(pbData), C.int(cbData))); err != nil {
		msg.lastError = err
	}
	return msg.lastError == nil
}

func (msg *Decryptor) update(buf []byte, n int, lastCall bool) bool {
	var lc C.BOOL
	if lastCall {
		lc = C.BOOL(1)
		msg.finalized = lastCall
	}
	return C.CryptMsgUpdate(msg.hMsg, (*C.BYTE)(unsafe.Pointer(&buf[0])), C.DWORD(n), lc) != 0
}

func (msg *Decryptor) GetEnvelopeAlgorithmID() (string, error) {
	var cbData C.DWORD
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_ENVELOPE_ALGORITHM_PARAM, 0, nil, &cbData) != 0
	}, "acquiring message envelope algorithm struct size"); err != nil {
		return "", err
	}
	envelopeAlgo := C.malloc(C.size_t(cbData))
	defer C.free(envelopeAlgo)
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_ENVELOPE_ALGORITHM_PARAM, 0, envelopeAlgo, &cbData) != 0
	}, "acquiring message envelope algorithm"); err != nil {
		return "", err
	}
	return C.GoString((*C.CRYPT_ALGORITHM_IDENTIFIER)(envelopeAlgo).pszObjId), nil
}

func (msg *Decryptor) GetInnerContentType() (string, error) {
	var cbData C.DWORD
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_INNER_CONTENT_TYPE_PARAM, 0, nil, &cbData) != 0
	}, "acquiring message content type string size"); err != nil {
		return "", err
	}
	envelopeAlgo := C.malloc(C.size_t(cbData))
	defer C.free(envelopeAlgo)
	if err := expectError(func() bool {
		return C.CryptMsgGetParam(msg.hMsg, C.CMSG_INNER_CONTENT_TYPE_PARAM, 0, envelopeAlgo, &cbData) != 0
	}, "acquiring message envelope algorithm"); err != nil {
		return "", err
	}
	return C.GoString((*C.char)(envelopeAlgo)), nil
}
