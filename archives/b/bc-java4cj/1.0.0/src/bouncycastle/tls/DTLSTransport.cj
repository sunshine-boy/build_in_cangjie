// DTLSTransport.cj — 自动翻译
// 源: org.bouncycastle.tls.DTLSTransport
// 模块: bouncycastle::tls

use std::io

class DTLSTransport {

    public func getReceiveLimit(): Int64 {
    return recordLayer.getReceiveLimit()
    }

    public func getSendLimit(): Int64 {
    return recordLayer.getSendLimit()
    }

    public func receive(buf: Array<Int8>, off: Int64, len: Int64, waitMillis: Int64): Int64 {
    return receive(buf, off, len, waitMillis, null)
    }

    public func receivePending(buf: Array<Int8>, off: Int64, len: Int64): Int64 {
    return receivePending(buf, off, len, null)
    }

    public func send(buf: Array<Int8>, off: Int64, len: Int64) {
    if (null == buf)        {
            throw new NullPointerException("'buf' cannot be null") {
    }
    if (off < 0 || off >= buf.size)        {
            throw new IllegalArgumentException("'off' is an invalid offset: " + off) {
    }
    if (len < 0 || len > buf.size - off)        {
            throw new IllegalArgumentException("'len' is an invalid length: " + len) {
    }
    try        {
            recordLayer.send(buf, off, len);
        }
    catch (TlsFatalAlert fatalAlert)        {
            recordLayer.fail(fatalAlert.getAlertDescription());
            throw fatalAlert;
        }
    catch (InterruptedIOException e)        {
            throw e;
        }
    catch (IOException e)        {
            recordLayer.fail(AlertDescription.internal_error);
            throw e;
        }
    catch (RuntimeException e)        {
            recordLayer.fail(AlertDescription.internal_error);
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func close() {
    recordLayer.close()
    }

}