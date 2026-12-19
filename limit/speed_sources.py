"""Read-only, local sources for the dashboard. Never reset a billing counter."""

import http.client
import json
import subprocess
import time

try:
    import grpc
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
except (ImportError, OSError):
    grpc = None


def _query_response():
    # Wire-compatible subset of Xray-core/app/stats/command/command.proto.
    # An empty QueryStatsRequest asks for all counters with reset=false.
    file = descriptor_pb2.FileDescriptorProto(name='speed.proto', syntax='proto3')
    stat = file.message_type.add(name='Stat')
    field = descriptor_pb2.FieldDescriptorProto
    stat.field.add(name='name', number=1, type=field.TYPE_STRING, label=field.LABEL_OPTIONAL)
    stat.field.add(name='value', number=2, type=field.TYPE_INT64, label=field.LABEL_OPTIONAL)
    response = file.message_type.add(name='QueryStatsResponse')
    response.field.add(name='stat', number=1, type=field.TYPE_MESSAGE, type_name='.Stat', label=field.LABEL_REPEATED)
    pool = descriptor_pool.DescriptorPool()
    pool.Add(file)
    desc = pool.FindMessageTypeByName('QueryStatsResponse')
    if hasattr(message_factory, 'GetMessageClass'):
        return message_factory.GetMessageClass(desc)
    return message_factory.MessageFactory(pool).GetPrototype(desc)  # Debian 11/12


try:
    _RESPONSE = _query_response() if grpc else None
except (AttributeError, TypeError, ValueError):
    # Incompatible optional protobuf packages must not prevent panel startup.
    grpc = None


class Xray:
    """One channel per active tenant; lean installations can still use the CLI."""

    def __init__(self, port):
        self.address = '127.0.0.1:%d' % port
        self.channel = None

    def close(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None

    def read(self, timeout):
        if not grpc:
            result = subprocess.run(['xray', 'api', 'statsquery', '--server=' + self.address],
                                    capture_output=True, timeout=timeout, check=True)
            stats = json.loads(result.stdout).get('stat') or []
            return {s['name']: int(s.get('value', 0)) for s in stats}
        if self.channel is None:
            self.channel = grpc.insecure_channel(self.address, options=(('grpc.enable_http_proxy', 0),))
        query = self.channel.unary_unary('/xray.app.stats.command.StatsService/QueryStats',
                                        response_deserializer=_RESPONSE.FromString)
        try:
            return {s.name: s.value for s in query(b'', timeout=timeout).stat}
        except grpc.RpcError:
            return {}


def _vless(stats, email, tag):
    def pair(prefix):
        return tuple(stats.get(prefix + '>>>traffic>>>' + d) for d in ('uplink', 'downlink'))

    values = pair('user>>>' + email)
    # Xray creates a user's counters lazily. Only an explicitly unused inbound
    # can confirm idle before the first user counters exist. Never bill/count
    # inbound byte deltas as client traffic.
    if values == (None, None) and pair('inbound>>>' + tag) == (0, 0):
        return 0, 0
    if None not in values and min(values) >= 0:
        return values


def _hy2(address, secret, timeout):
    host, _, port = address.rpartition(':')
    if host != '127.0.0.1' or not port.isdecimal() or not 31000 <= int(port) <= 31999 or not secret:
        return None
    # This is one dedicated tenant node. Do not follow redirects, use HTTP
    # proxies or pass the clear flag. Empty success = no clients yet.
    conn = http.client.HTTPConnection('127.0.0.1', int(port), timeout=timeout)
    try:
        conn.request('GET', '/traffic', headers={'Authorization': secret})
        response = conn.getresponse()
        if response.status != 200:
            return None
        rows = json.loads(response.read(1024 * 1024))
        if not isinstance(rows, dict):
            return None
        up = down = 0
        for row in rows.values():
            tx, rx = row['tx'], row['rx']
            if type(tx) is not int or type(rx) is not int or min(tx, rx) < 0:
                return None
            up += tx
            down += rx
        return up, down
    finally:
        conn.close()


def collect(xray, vless, hy2):
    """Return only observed nodes, timestamped when each source responded."""
    deadline = time.monotonic() + .75
    out = {}
    if vless and xray:
        try:
            stats = xray.read(.3)
            at = time.monotonic()
            for key, email, tag in vless:
                values = _vless(stats, email, tag)
                if values is not None:
                    out['vless', key] = (at, *values)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
            pass
    for key, address, secret in hy2:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            values = _hy2(address, secret, min(.2, remaining))
            if values is not None:
                out['hy2', key] = (time.monotonic(), *values)
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
            pass
    return out
