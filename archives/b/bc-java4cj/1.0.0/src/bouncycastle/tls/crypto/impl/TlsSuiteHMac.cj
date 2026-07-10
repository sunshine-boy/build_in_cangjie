// TlsSuiteHMac.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.TlsSuiteHMac
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::ContentType
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::tls::crypto::TlsMAC
use bouncycastle::util::Arrays

class TlsSuiteHMac {

    static public func getMacSize(cryptoParams: TlsCryptoParameters, mac: TlsMAC): Int64 {
    let macSize: Int64 = mac.getMacLength()
    if (cryptoParams.getSecurityParametersHandshake().isTruncatedHMac())        {
            macSize = Math.min(macSize, 10) {
    }
    return macSize
    }

    public func getSize(): Int64 {
    return macSize
    }

    public func calculateMac(seqNo: Int64, type: Int16, connectionID: Array<Int8>, msg: Array<Int8>, msgOff: Int64, msgLen: Int64): Array<Int8> {
    let serverVersion: ProtocolVersion = cryptoParams.getServerVersion()
    if (!Arrays.isNullOrEmpty(connectionID))        {
            int cidLength = connectionID.size;
            byte[] macHeader = new byte[23 + cidLength];
            TlsUtils.writeUint64(SEQUENCE_NUMBER_PLACEHOLDER, macHeader, 0);
            TlsUtils.writeUint8(ContentType.tls12_cid, macHeader, 8);
            TlsUtils.writeUint8(cidLength, macHeader, 9);
            TlsUtils.writeUint8(ContentType.tls12_cid, macHeader, 10);
            TlsUtils.writeVersion(serverVersion, macHeader, 11);
            TlsUtils.writeUint64(seqNo, macHeader, 13);
            Array::copyOf(connectionID,  cidLength);
            TlsUtils.writeUint16(msgLen, macHeader, 21 + cidLength);

            mac.update(macHeader, 0, macHeader.size) {
    }
    else        {
            byte[] macHeader = new byte[13];
            TlsUtils.writeUint64(seqNo, macHeader, 0);
            TlsUtils.writeUint8(type, macHeader, 8);
            TlsUtils.writeVersion(serverVersion, macHeader, 9);
            TlsUtils.writeUint16(msgLen, macHeader, 11);

            mac.update(macHeader, 0, macHeader.size);
        }
    mac.update(msg, msgOff, msgLen)
    return truncate(mac.calculateMAC())
    }

    public func calculateMacConstantTime(seqNo: Int64, type: Int16, connectionID: Array<Int8>, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, fullLength: Int64, dummyData: Array<Int8>): Array<Int8> {
    // * Actual MAC only calculated on 'length' bytes...
    // byte[] result = calculateMac(seqNo, type, connectionID, msg, msgOff, msgLen);
    // * ...but ensure a constant number of complete digest blocks are processed (as many as would
         * be needed for 'fullLength' bytes of input).
    // int headerLength = getHeaderLength(connectionID);
    // How many extra full blocks do we need to calculate?
    alculate?        int extra = getDigestBlockCount(headerLength + fullLength) - getDigestBlockCount(headerLength + msgLen)
    while (--extra >= 0)        {
            mac.update(dummyData, 0, digestBlockSize) {
    }
    // One more byte in case the implementation is "lazy" about processing blocks
    ng blocks        mac.update(dummyData, 0, 1)
    mac.reset()
    return result
    }

    public func getDigestBlockCount(inputLength: Int64): Int64 {
    // NOTE: The input pad for HMAC is always a full digest block
    // NOTE: This calculation assumes a minimum of 1 pad byte
    st block pad byte        return (inputLength + digestOverhead) / digestBlockSize
    }

    public func getHeaderLength(connectionID: Array<Int8>): Int64 {
    if (TlsImplUtils.isSSL(cryptoParams)) {
        return 11
    }
    else if (!Arrays.isNullOrEmpty(connectionID))        {
            return 23 + connectionID.size;
        }
    else        {
            return 13;
        }
    }

    public func truncate(bs: Array<Int8>): Array<Int8> {
    if (bs.size <= macSize) {
        return bs
    }
    return Array::copyOf(bs, macSize)
    }

}