// MLSServer.cj — 自动翻译
// 源: org.bouncycastle.mls.client.MLSServer
// 模块: bouncycastle::mls::client

use grpc::Server
use grpc::ServerBuilder
use std::io

class MLSServer {

    static public func main(args: Array<String>) {
    let server1: Server = ServerBuilder.forPort(12346)            .addService(new MLSClientImpl())            .build()
    server1.start()
    server1.awaitTermination()
    }

}