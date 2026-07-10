// BCPGInputStream.cj — 自动翻译
// 源: org.bouncycastle.bcpg.BCPGInputStream
// 模块: bouncycastle::bcpg

use bouncycastle::util::io::Streams
use std::io

class BCPGInputStream {

    static public func wrap(in: InputStream): BCPGInputStream {
    if (in instanceof BCPGInputStream)        {
            return (BCPGInputStream) {
        in
    }
    return BCPGInputStream(in)
    }

    public func available(): Int64 {
    return in.available()
    }

    public func markSupported(): Bool {
    return in.markSupported()
    }

    public func mark(readLimit: Int64) {
    mNext = next
    mNextB = nextB
    in.mark(readLimit)
    }

    public func reset() {
    next = mNext
    nextB = mNextB
    in.reset()
    }

    public func read(): Int64 {
    if (next) {
        next = false;

            return nextB
    }
    else        {
            return in.read();
        }
    }

    public func readFully(buf: Array<Int8>, off: Int64, len: Int64) {
    if (Streams.readFully(this, buf, off, len) < len)        {
            throw new EOFException() {
    }
    }

    public func readAll(): Array<Int8> {
    return Streams.readAll(this)
    }

    public func nextPacketTag(): Int64 {
    if (!next)        {
            try
            {
                nextB = in.read();
            }
            catch (EOFException e) {
        nextB = -1;
            }

            next = true
    }
    if (nextB < 0) {
        return nextB
    }
    let maskB: Int64 = nextB & 0x3f
    if ((nextB & 0x40) == 0) {
        // old        {
            maskB >>= 2;
    }
    return maskB
    }

    public func readPacket(): Packet {
    let hdr: Int64 = this.read()
    if (hdr < 0) {
        return null
    }
    if ((hdr & 0x80) == 0)        {
            throw new IOException("invalid header encountered") {
    }
    let newPacket: Bool = (hdr & 0x40) != 0
    let tag: Int64 = 0
    let bodyLen: Int64 = 0
    let partial: Bool = false
    if (newPacket)        {
            tag = hdr & 0x3f;

            int    l = this.read();

            if (l < 192)
            {
                bodyLen = l;
            }
            else if (l <= 223)
            {
                int b = in.read();

                bodyLen = ((l - 192) << 8) + (b) + 192;
            }
            else if (l == 255)
            {
                bodyLen = (in.read() << 24) | (in.read() << 16) |  (in.read() << 8)  | in.read();
            }
            else
            {
                partial = true;
                bodyLen = 1 << (l & 0x1f) {
        ;
            }
    }
    else        {
            int lengthType = hdr & 0x3;

            tag = (hdr & 0x3f) >> 2;

            switch (lengthType)
            {
            case 0:
                bodyLen = this.read();
                break;
            case 1:
                bodyLen = (this.read() << 8) | this.read();
                break;
            case 2:
                bodyLen = (this.read() << 24) | (this.read() << 16) | (this.read() << 8) | this.read();
                break;
            case 3:
                partial = true;
                break;
            default:
                throw new IOException("unknown length type encountered");
            }
        }
    var objStream: BCPGInputStream
    objStream = this
    match (tag)        {
        case RESERVED:
            return new InputStreamPacket(objStream);
        case PUBLIC_KEY_ENC_SESSION:
            return new PublicKeyEncSessionPacket(objStream);
        case SIGNATURE:
            return new SignaturePacket(objStream);
        case SYMMETRIC_KEY_ENC_SESSION:
            return new SymmetricKeyEncSessionPacket(objStream);
        case ONE_PASS_SIGNATURE:
            return new OnePassSignaturePacket(objStream);
        case SECRET_KEY:
            return new SecretKeyPacket(objStream);
        case PUBLIC_KEY:
            return new PublicKeyPacket(objStream);
        case SECRET_SUBKEY:
            return new SecretSubkeyPacket(objStream);
        case COMPRESSED_DATA:
            return new CompressedDataPacket(objStream);
        case SYMMETRIC_KEY_ENC:
            return new SymmetricEncDataPacket(objStream);
        case MARKER:
            return new MarkerPacket(objStream);
        case LITERAL_DATA:
            return new LiteralDataPacket(objStream);
        case TRUST:
            return new TrustPacket(objStream);
        case USER_ID:
            return new UserIDPacket(objStream);
        case USER_ATTRIBUTE:
            return new UserAttributePacket(objStream);
        case PUBLIC_SUBKEY:
            return new PublicSubkeyPacket(objStream);
        case SYM_ENC_INTEGRITY_PRO:
            return new SymmetricEncIntegrityPacket(objStream);
        case MOD_DETECTION_CODE:
            return new ModDetectionCodePacket(objStream);
        case EXPERIMENTAL_1:
        case EXPERIMENTAL_2:
        case EXPERIMENTAL_3:
        case EXPERIMENTAL_4:
            return new ExperimentalPacket(tag, objStream);
        default:
            throw new IOException("unknown packet type encountered: " + tag) {
    }
    }

    public func close() {
    in.close()
    }

    public func skipMarkerPackets(): Int64 {
    var tag: Int64
    while ((tag = nextPacketTag()) == PacketTags.MARKER)        {
            readPacket() {
    }
    return tag
    }

    public func loadDataLength(): Int64 {
    let l: Int64 = in.read()
    if (l < 0) {
        return -1
    }
    partial = false
    if (l < 192) {
        dataLength = l
    }
    else if (l <= 223)            {
                dataLength = ((l - 192) << 8) + (in.read()) + 192;
            }
    else if (l == 255)            {
                dataLength = (in.read() << 24) | (in.read() << 16) |  (in.read() << 8)  | in.read();
            }
    else            {
                partial = true;
                dataLength = 1 << (l & 0x1f);
            }
    return dataLength
    }

}