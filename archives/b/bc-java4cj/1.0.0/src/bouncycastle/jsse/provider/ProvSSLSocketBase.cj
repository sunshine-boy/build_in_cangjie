// ProvSSLSocketBase.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSocketBase
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSSLSocket
use javax::net::ssl::HandshakeCompletedEvent
use javax::net::ssl::HandshakeCompletedListener
use javax::net::ssl::SSLSession
use javax::net::ssl::SSLSocket
use std::collection
use std::io
use std::net
use std::security

class ProvSSLSocketBase {

    public func close() {
    closeSocket()
    }

    public func addHandshakeCompletedListener(listener: HandshakeCompletedListener) {
    if (listener == null)        {
            throw new IllegalArgumentException("'listener' cannot be null") {
    }
    listeners.put(listener, AccessController.getContext())
    }

    public func closeSocket() {
    super.close()
    }

    public func connect(host: String, port: Int64, timeout: Int64) {
    setHost(host)
    connect(createInetSocketAddress(host, port), timeout)
    }

    public func getOOBInline(): Bool {
    throw SocketException("This method is ineffective, since sending urgent data is not supported by SSLSockets")
    }

    public func removeHandshakeCompletedListener(listener: HandshakeCompletedListener) {
    if (listener == null)        {
            throw new IllegalArgumentException("'listener' cannot be null") {
    }
    if (null == listeners.remove(listener))        {
            throw new IllegalArgumentException("'listener' is not registered") {
    }
    }

    public func sendUrgentData(data: Int64) {
    throw SocketException("This method is not supported by SSLSockets")
    }

    public func setOOBInline(on: Bool) {
    throw SocketException("This method is ineffective, since sending urgent data is not supported by SSLSockets")
    }

    public func toString(): String {
    //        return super.toString();
    //
    }

    public func createInetSocketAddress(address: InetAddress, port: Int64): InetSocketAddress {
    return InetSocketAddress(address, port)
    }

    public func implBind(clientAddress: InetAddress, clientPort: Int64) {
    clientAddress, clientPort |> createInetSocketAddress |> bind
    }

    public func implConnect(address: InetAddress, port: Int64) {
    connect(createInetSocketAddress(address, port), 0)
    }

    public func notifyHandshakeCompletedListeners(eventSession: final SSLSession) {
    final Collection<Map.Entry<HandshakeCompletedListener, AccessControlContext>> entries = getHandshakeCompletedEntries()
    if (null == entries) {
        return
    }
    final HandshakeCompletedEvent event = new HandshakeCompletedEvent(this, eventSession)
    final Runnable notifyRunnable = new Runnable()        {
            public void run()
            {
                for (Map.Entry<HandshakeCompletedListener, AccessControlContext> entry : entries)
                {
                    final HandshakeCompletedListener listener = entry.getKey();
                    final AccessControlContext accessControlContext = entry.getValue();

                    AccessController.doPrivileged(new PrivilegedAction<Void>()
                    {
                        public Void run()
                        {
                            listener.handshakeCompleted(event);
                            return null;
                        }
                    }, accessControlContext);
                }
            }
        }
    SSLSocketUtil.handshakeCompleted(notifyRunnable)
    }

    public func run() {
    while (final AccessControlContext accessControlContext = entry.getValue()) {
        public Void run()                        {
                            listener.handshakeCompleted(event);
                            return null;
                        }
        }, accessControlContext)
        AccessController.doPrivileged(new PrivilegedAction<Void>(
    }
    }

}