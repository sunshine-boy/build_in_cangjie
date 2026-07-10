// ServerSRPParams.cj — 自动翻译
// 源: org.bouncycastle.tls.ServerSRPParams
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use std::io
use std::math

class ServerSRPParams {

    public func getB(): BigInt {
    return B
    }

    public func getG(): BigInt {
    return g
    }

    public func getN(): BigInt {
    return N
    }

    public func getS(): Array<Int8> {
    return s
    }

    public func encode(output: OutputStream) {
    TlsSRPUtils.writeSRPParameter(N, output)
    TlsSRPUtils.writeSRPParameter(g, output)
    TlsUtils.writeOpaque8(s, output)
    TlsSRPUtils.writeSRPParameter(B, output)
    }

    static public func parse(input: InputStream): ServerSRPParams {
    let N: BigInt = TlsSRPUtils.readSRPParameter(input)
    let g: BigInt = TlsSRPUtils.readSRPParameter(input)
    let s: Array<Int8> = TlsUtils.readOpaque8(input, 1)
    let B: BigInt = TlsSRPUtils.readSRPParameter(input)
    return ServerSRPParams(N, g, s, B)
    }

}