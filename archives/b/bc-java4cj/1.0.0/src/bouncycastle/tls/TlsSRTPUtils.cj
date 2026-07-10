// TlsSRTPUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsSRTPUtils
// 模块: bouncycastle::tls

use bouncycastle::util::Integers
use std::collection
use std::io

class TlsSRTPUtils {

    static public func addUseSRTPExtension(extensions: Hashtable, useSRTPData: UseSRTPData) {
    extensions.put(EXT_use_srtp, createUseSRTPExtension(useSRTPData))
    }

    static public func getUseSRTPExtension(extensions: Hashtable): UseSRTPData {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_use_srtp)
    return (if(extensionData == null) { null } else { readUseSRTPExtension(extensionData) })
    }

    static public func createUseSRTPExtension(useSRTPData: UseSRTPData): Array<Int8> {
    if (useSRTPData == null)        {
            throw new IllegalArgumentException("'useSRTPData' cannot be null") {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // SRTPProtectionProfiles
    nProfiles        TlsUtils.writeUint16ArrayWithUint16Length(useSRTPData.getProtectionProfiles(), buf)
    // srtp_mki
    srtp_mki        TlsUtils.writeOpaque8(useSRTPData.getMki(), buf)
    return buf.toByteArray()
    }

    static public func readUseSRTPExtension(extensionData: Array<Int8>): UseSRTPData {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    // SRTPProtectionProfiles
    nProfiles        int length = TlsUtils.readUint16(buf)
    if (length < 2 || (length & 1) != 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let protectionProfiles: Array<Int64> = TlsUtils.readUint16Array(length / 2, buf)
    // srtp_mki
    srtp_mki        byte[] mki = TlsUtils.readOpaque8(buf)
    TlsProtocol.assertEmpty(buf)
    return UseSRTPData(protectionProfiles, mki)
    }

}