"""SNMP response training, compatibility, strict thresholds, and R8."""

import json

import pytest
from scapy.layers.inet import IP, ICMP, UDP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iot_guardian.baseline import export_baseline
from iot_guardian.cli import main
from iot_guardian.detector import detect_features
from iot_guardian.feature_extractor import extract_features
from iot_guardian.pcap_reader import CaptureError
from test_baseline import MAC, row, train, write_features
from test_reader import write_fixture


PEER = "00:11:22:33:44:55"
EXTRA = ("inbound_syn_count", "inbound_udp_count", "inbound_icmp_echo_request_count", "outbound_snmp_response_count")


def feature(time, count):
    return {**row(time), "inbound_syn_count": "0", "inbound_udp_count": "0",
            "inbound_icmp_echo_request_count": "0", "outbound_snmp_response_count": str(count)}


def make_baseline(tmp_path):
    source = write_features(tmp_path / "training.csv", [feature("2017-01-01T00:00:00Z", 0),
        feature("2017-01-01T00:01:00Z", 2), feature("2017-01-02T00:00:00Z", 999)], extra=EXTRA)
    baseline = train(source)
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    return source, path, baseline


def test_r8_statistics_split_isolation_strict_threshold_and_immutable_scoring(tmp_path):
    _, path, baseline = make_baseline(tmp_path)
    assert baseline["schema_version"] == 6
    assert baseline["profiles"][0]["statistics"]["outbound_snmp_response_count"] == {"mean": 1, "std": 1, "threshold": 4}
    before = path.read_bytes()
    source = write_features(tmp_path / "score.csv", [feature("2017-01-02T00:00:00Z", 4),
                           feature("2017-01-02T00:01:00Z", 5)], extra=EXTRA)
    alerts, windows, summary = detect_features(source, path, start="2017-01-02", end="2017-01-03")
    assert [a["rule_id"] for a in alerts] == ["R8"]
    assert [w["is_anomaly"] for w in windows] == [False, True]
    assert summary["active_rules"] == ["R1", "R2", "R3", "R4", "R6", "R7", "R8"]
    assert "not confirmed attacks" in json.loads(alerts[0]["evidence"])["scope"]
    assert path.read_bytes() == before


@pytest.mark.parametrize("value", ["", "-1", "nan", "1.5"])
def test_invalid_snmp_counts_rejected(tmp_path, value):
    _, baseline, _ = make_baseline(tmp_path)
    source = write_features(tmp_path / "bad.csv", [feature("2017-01-01T00:00:00Z", value),
                            feature("2017-01-01T00:01:00Z", 0)], extra=EXTRA)
    with pytest.raises(CaptureError, match="outbound_snmp_response_count"):
        train(source)
    write_features(source, [feature("2017-01-02T00:00:00Z", value)], extra=EXTRA)
    with pytest.raises(CaptureError, match="outbound_snmp_response_count"):
        detect_features(source, baseline, start="2017-01-02", end="2017-01-03")


def test_missing_stats_columns_and_bad_settings(tmp_path):
    source, path, baseline = make_baseline(tmp_path)
    old = write_features(tmp_path / "old.csv", [row("2017-01-02T00:00:00Z")])
    with pytest.raises(CaptureError, match="re-extract"):
        detect_features(old, path, start="2017-01-02", end="2017-01-03")
    for settings in ({"snmp_response_sigma": -1}, {"min_outbound_snmp_response_threshold": float("inf")}):
        with pytest.raises(CaptureError, match="finite and nonnegative"):
            train(source, **settings)
    assert train(source, snmp_response_sigma=1, min_outbound_snmp_response_threshold=7)["profiles"][0]["statistics"]["outbound_snmp_response_count"]["threshold"] == 7
    del baseline["profiles"][0]["statistics"]["outbound_snmp_response_count"]
    path.write_text(json.dumps(baseline))
    with pytest.raises(CaptureError, match="Malformed baseline"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")


def test_old_baseline_does_not_silently_enable_snmp_rule(tmp_path):
    source = write_features(tmp_path / "old.csv", [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")])
    baseline = train(source)
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    source = write_features(tmp_path / "score.csv", [feature("2017-01-02T00:00:00Z", 999)], extra=EXTRA)
    alerts, _, summary = detect_features(source, path, start="2017-01-02", end="2017-01-03")
    assert alerts == [] and "R8" not in summary["active_rules"]
    assert any("R8 outgoing" in w for w in summary["warnings"])



def test_response_direction_pdu_ports_fragments_and_boundaries(tmp_path):
    from scapy.layers.snmp import SNMP, SNMPresponse, SNMPget, SNMPtrapv2
    def packet(pdu, outgoing=True, port=161, version=1):
        return Ether(src=MAC if outgoing else PEER, dst=PEER if outgoing else MAC)/IP(src="192.168.1.2", dst="192.168.1.3")/UDP(sport=port,dport=5000)/SNMP(version=version,PDU=pdu)
    valid=packet(SNMPresponse())
    fragment=valid.copy();fragment[IP].flags="MF"
    packets=[valid,valid,packet(SNMPresponse(),port=9999),packet(SNMPresponse(),outgoing=False),packet(SNMPget()),packet(SNMPtrapv2()),fragment,packet(SNMPresponse(),version=3),Ether(src=MAC,dst=PEER)/IP()/UDP(sport=161)/Raw(b"junk")]
    path=write_fixture(tmp_path/'snmp.pcap',[(i,0,bytes(p)) for i,p in enumerate(packets)]+[(60,0,bytes(valid))])
    rows,_=extract_features(path,device_mac=MAC,capture_id='fixture')
    assert [r['outbound_snmp_response_count'] for r in rows]==[3,1]
    rows,_=extract_features(path,device_mac=MAC,capture_id='fixture',window_seconds=300)
    assert rows[0]['outbound_snmp_response_count']==4


def test_cli_snmp_threshold_floor(tmp_path,capsys):
    from scapy.layers.snmp import SNMP, SNMPresponse
    normal=bytes(Ether(src=PEER,dst=MAC)/IP()/UDP()/Raw(b'ordinary'))
    response=bytes(Ether(src=MAC,dst=PEER)/IP()/UDP(sport=161,dport=5000)/SNMP(PDU=SNMPresponse()))
    path=write_fixture(tmp_path/'cli.pcap',[(0,0,normal),(60,0,normal)]+[(86400+i,0,response) for i in range(4)])
    features=tmp_path/'features.csv';baseline=tmp_path/'baseline.json'
    assert main(['extract','--pcap',str(path),'--device-mac',MAC,'--capture-id','fixture','--out',str(features)])==0
    capsys.readouterr()
    assert main(['train','--features',str(features),'--start','1970-01-01','--end','1970-01-02','--normal-source','fixture','--min-training-windows','2','--snmp-response-sigma','3','--min-outbound-snmp-response-threshold','3','--out',str(baseline)])==0
    capsys.readouterr()
    assert main(['detect','--features',str(features),'--baseline',str(baseline),'--start','1970-01-02','--end','1970-01-03','--out',str(tmp_path/'alerts.csv')])==0
    assert json.loads(capsys.readouterr().out)['rule_alert_counts']['R8']==1

def test_complete_ipv6_response_and_truncated_or_trailing_payload(tmp_path):
    from scapy.layers.snmp import SNMP, SNMPresponse
    response=Ether(src=MAC,dst=PEER)/IPv6()/UDP(sport=9999,dport=5000)/SNMP(PDU=SNMPresponse())
    raw=bytes(response)
    trailing=Ether(src=MAC,dst=PEER)/IP()/UDP(sport=161)/Raw(bytes(SNMP(PDU=SNMPresponse()))+b'junk')
    path=write_fixture(tmp_path/'scope.pcap',[(0,0,raw),(1,0,raw[:-4]),(2,0,bytes(trailing))])
    rows,_=extract_features(path,device_mac=MAC,capture_id='fixture')
    assert rows[0]['outbound_snmp_response_count']==1


def test_schema5_stays_r7_only(tmp_path):
    from test_icmp_echo import feature as old_feature, EXTRA as OLD_EXTRA
    training=write_features(tmp_path/'old.csv',[old_feature('2017-01-01T00:00:00Z',0),old_feature('2017-01-01T00:01:00Z',0)],extra=OLD_EXTRA)
    baseline=train(training);assert baseline['schema_version']==5
    path=tmp_path/'baseline.json';export_baseline(path,baseline)
    scoring=write_features(tmp_path/'score.csv',[feature('2017-01-02T00:00:00Z',999)],extra=EXTRA)
    alerts,_,summary=detect_features(scoring,path,start='2017-01-02',end='2017-01-03')
    assert not alerts and 'R7' in summary['active_rules'] and 'R8' not in summary['active_rules']
