**********
Monitoring
**********

The SCION services export Prometheus metrics on the address set by
:option:`metrics.prometheus <common-conf-toml metrics.prometheus>`; the manual of each service
lists them. :file-ref:`dist/monitoring` has default alerting rules and Grafana dashboards for
the :doc:`router`, the :doc:`control` and the :doc:`gateway`.

Setup
=====

The rules and dashboards identify services by the ``job`` and ``instance`` labels.

Add :file-ref:`dist/monitoring/prometheus/scion-alerts.yml` to the Prometheus configuration:

.. code-block:: yaml

   rule_files:
     - /etc/prometheus/scion-alerts.yml

Some alerts have a warning and a critical rule with the same name, and both fire past the
critical threshold. To get only the critical one, add an Alertmanager inhibit rule:

.. code-block:: yaml

   inhibit_rules:
     - source_matchers: [severity="critical"]
       target_matchers: [severity="warning"]
       equal: [alertname, job, instance]

Import the dashboards from :file-ref:`dist/monitoring/grafana` into Grafana 10.4 or later. Each
dashboard lets you pick the Prometheus data source, the job and the instances.

No rule alerts on services that cannot be scraped; use a generic ``up == 0`` rule for that.

Alerts
======

.. list-table::
   :header-rows: 1
   :widths: 30 10 60

   * - Alert
     - Severity
     - Fires when
   * - ``SCIONASCertificateExpiry``
     - warning
     - The signer of a control service expires in less than 24 hours.
   * -
     - critical
     - The signer of a control service expires in less than 6 hours.
   * - ``SCIONCACertificateExpiry``
     - warning
     - The CA certificate of a control service expires in less than 3 days.
   * -
     - critical
     - The CA certificate of a control service expires in less than 1 day.
   * - ``SCIONTRCExpiry``
     - warning
     - The latest TRC of the local ISD expires in less than 30 days.
   * -
     - critical
     - The latest TRC of the local ISD expires in less than 7 days.
   * - ``SCIONRouterInterfaceDown``
     - critical
     - The BFD session of an inter-AS interface is down for 1 minute.
   * - ``SCIONRouterSiblingUnreachable``
     - critical
     - The BFD session to a sibling router is down for 1 minute.
   * - ``SCIONRouterHighDropRate``
     - warning
     - A router drops more than 1% of the packets it receives, for 10 minutes.
   * -
     - critical
     - A router drops more than 5% of the packets it receives, for 10 minutes.
   * - ``SCIONBeaconReceptionStalled``
     - warning
     - A control service has not accepted a beacon for 15 minutes.
   * - ``SCIONBeaconOriginationStalled``
     - warning
     - A control service has not originated a beacon for 15 minutes.
   * - ``SCIONBeaconPropagationStalled``
     - warning
     - A control service has not propagated a beacon for 15 minutes.
   * - ``SCIONSegmentRegistrationStalled``
     - warning
     - A control service has not registered a segment of one type for 15 minutes.

The expiry alerts wait 10 minutes, so that control services that are still starting do not
trigger them. To change a threshold, edit a copy of the rule file.

Certificate and TRC expiry
--------------------------

The control service needs a valid signer to sign beacons and path segments. The signer
expires with the AS certificate, or with the TRC if that expires first.

A CA issues AS certificates for 3 days by default
(:option:`ca.max_as_validity <control-conf-toml ca.max_as_validity>`), and ASes renew them
well before that, for example with 56 hours left
(:doc:`/command/scion-pki/scion-pki_certificate_renew`). With less than 24 hours left, the
renewal has failed. With less than 6 hours left, there is little time to fix it.

The CA certificate thresholds follow the rollover in :doc:`/cryptography/ca-operations`: a new
CA certificate takes over 4 days before the old one expires, so the one in use has at least 4
days left. With less than 3 days left, the rollover is late. These alerts only apply to
control services that act as a CA.

A TRC update needs signatures from the voting ASes of the ISD, which takes time to organize.
So the warning starts 30 days ahead.

Interfaces
----------

The interface alerts use the BFD state of the router, so links with BFD disabled never alert.
By default, BFD detects a broken link within about a second; the alerts wait 1 minute to skip
short outages.

Router drop rate
----------------

``SCIONRouterHighDropRate`` compares the dropped to the received packets of a router over 5
minutes. A healthy router drops almost nothing, so 1% points to overload, malformed traffic or
an attack. The router dashboard shows the drop reasons.

The alert also needs more than 1 drop per second, because a few stray packets give an idle
router a high ratio.

Stalled beaconing
-----------------

By default, a control service originates, propagates and registers beacons every 5 seconds
(:option:`beaconing.origination_interval <control-conf-toml beaconing.origination_interval>`
and the options after it). A beaconing alert fires after 15 minutes without success: a 10
minute window plus 5 minutes of ``for``. With intervals of more than a minute, widen the
window.

The rules only watch what a control service has done at least once: a core AS without core
links never receives beacons, and a leaf AS never propagates them. Non-core ASes are the
exception, as they must receive beacons. ``SCIONBeaconReceptionStalled`` fires for them even
if they have never received one.

``SCIONSegmentRegistrationStalled`` fires per segment type. If down segment registration
fails, other ASes cannot find paths to this AS.

Dashboards
==========

SCION Router
   A map of the ASes and links, interface and sibling state, BFD, traffic by interface, traffic
   type and packet size, drops by reason and interface, and known service instances.

SCION Control Service
   Expiry of the signer, the CA certificate and the TRC, beaconing, path segment lookups and
   registrations, trust material and renewal requests, and database errors.

SCION IP Gateway
   Traffic to and from remote ASes, discarded frames and packets, I/O errors, sessions,
   path monitoring, remote gateway and prefix discovery, and routing chains.

Each dashboard starts with an overview and the selected instances, with their element ID,
version and uptime. It ends with the CPU, memory and goroutines of the processes.
