#!/usr/bin/env python3

# Copyright 2026 ETH Zurich
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import threading
import time

from plumbum import local

from acceptance.common import base


class Test(base.TestTopogen):
    """
    Tests the path failover of pkg/snet/failover on a link that goes down.

    The client in AS 1-ff00:0:111 has two paths to the server in AS 1-ff00:0:112
    (see topology.topo). It sends over the path leaving through interface 1,
    while the server echoes everything back. During the run, the router on the
    remote side of that link (br1-ff00_0_110-1) is stopped. BFD in the client's
    router then reports the link as down and the router answers with SCMP
    External Interface Down, on which the client must switch to the backup path
    leaving through interface 2.

    The checks are done by the client, see failover-app/main.go.
    """

    client = "tester_1-ff00_0_111"
    server = "tester_1-ff00_0_112"
    server_port = 31000
    # The router on the 1-ff00:0:110 side of the primary link 110#1 <-> 111#1.
    router_to_stop = "br1-ff00_0_110-1"
    stop_after_seconds = 5

    def _run(self):
        self.await_connectivity()

        app = local["realpath"](self.get_executable("failover-app").executable).strip()
        for container in (self.client, self.server):
            self.dc("cp", app, container + ":/bin/")

        server_ip = self.dc.execute(self.server, "sh", "-c", "echo $SCION_LOCAL_ADDR").strip()
        self.dc.execute_detached(self.server, "failover-app", "-mode", "server",
                                 "-port", str(self.server_port))
        time.sleep(2)

        stopper = threading.Timer(self.stop_after_seconds, self._stop_router)
        stopper.start()
        try:
            output = self.dc.execute(
                self.client, "failover-app", "-mode", "client",
                "-remote", "1-ff00:0:112,%s:%d" % (server_ip, self.server_port),
                "-primary-ifid", "1",
                "-duration", "15s")
        finally:
            stopper.join()
        print(output)

    def _stop_router(self):
        print("Stopping %s to take down link 1-ff00:0:111#1" % self.router_to_stop)
        self.dc.stop_container(self.router_to_stop)


if __name__ == "__main__":
    base.main(Test)
