"""
Tests need a local clickhouse instance running, this can best be done using
```sh
docker run -d -p 18123:8123 -p9000:9000 --name clickhouse-test --ulimit nofile=262144:262144 --rm clickhouse/clickhouse-server
```
"""

from typing import Any

import clickhouse_driver
from clickhouse_driver import Client, connect

import mytracelight_sdk
from mytracelight_sdk import capture_message
from mytracelight_sdk.integrations.clickhouse_driver import ClickhouseDriverIntegration
from tests.conftest import ApproxDict

EXPECT_PARAMS_IN_SELECT = True
if clickhouse_driver.VERSION < (0, 2, 6):
    EXPECT_PARAMS_IN_SELECT = False


def test_clickhouse_client_breadcrumbs(mytracelight_init, capture_events) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
    )
    events = capture_events()

    client = Client("localhost")
    client.execute("DROP TABLE IF EXISTS test")
    client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
    client.execute("INSERT INTO test (x) VALUES", [{"x": 100}])
    client.execute("INSERT INTO test (x) VALUES", [[170], [200]])

    res = client.execute("SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 150})
    assert res[0][0] == 370

    capture_message("hi")

    (event,) = events

    expected_breadcrumbs: "list[dict[str, Any]]" = [
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "DROP TABLE IF EXISTS test",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "CREATE TABLE test (x Int32) ENGINE = Memory",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "SELECT sum(x) FROM test WHERE x > 150",
            "type": "default",
        },
    ]

    for crumb in expected_breadcrumbs:
        crumb["data"] = ApproxDict(crumb["data"])

    for crumb in event["breadcrumbs"]["values"]:
        crumb.pop("timestamp", None)

    actual_query_breadcrumbs = [
        breadcrumb
        for breadcrumb in event["breadcrumbs"]["values"]
        if breadcrumb["category"] == "query"
    ]

    assert actual_query_breadcrumbs == expected_breadcrumbs


def test_clickhouse_client_breadcrumbs_with_data_collection(
    mytracelight_init, capture_events
) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        data_collection={"database_query_data": True},
    )
    events = capture_events()

    client = Client("localhost")
    client.execute("DROP TABLE IF EXISTS test")
    client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
    client.execute("INSERT INTO test (x) VALUES", [{"x": 100}])
    client.execute("INSERT INTO test (x) VALUES", [[170], [200]])

    res = client.execute("SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 150})
    assert res[0][0] == 370

    capture_message("hi")

    (event,) = events

    expected_breadcrumbs: "list[dict[str, Any]]" = [
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
                "db.result": [],
            },
            "message": "DROP TABLE IF EXISTS test",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
                "db.result": [],
            },
            "message": "CREATE TABLE test (x Int32) ENGINE = Memory",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
                "db.result": [[370]],
            },
            "message": "SELECT sum(x) FROM test WHERE x > 150",
            "type": "default",
        },
    ]

    for crumb in expected_breadcrumbs:
        crumb["data"] = ApproxDict(crumb["data"])

    for crumb in event["breadcrumbs"]["values"]:
        crumb.pop("timestamp", None)

    assert event["breadcrumbs"]["values"] == expected_breadcrumbs


def test_clickhouse_client_breadcrumbs_with_data_collection_disabled(
    mytracelight_init, capture_events
) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        data_collection={"database_query_data": False},
    )
    events = capture_events()

    client = Client("localhost")
    client.execute("DROP TABLE IF EXISTS test")
    client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
    client.execute("INSERT INTO test (x) VALUES", [{"x": 100}])
    client.execute("INSERT INTO test (x) VALUES", [[170], [200]])

    res = client.execute("SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 150})
    assert res[0][0] == 370

    capture_message("hi")

    (event,) = events

    expected_breadcrumbs: "list[dict[str, Any]]" = [
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "DROP TABLE IF EXISTS test",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "CREATE TABLE test (x Int32) ENGINE = Memory",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "SELECT sum(x) FROM test WHERE x > 150",
            "type": "default",
        },
    ]

    for crumb in expected_breadcrumbs:
        crumb["data"] = ApproxDict(crumb["data"])

    for crumb in event["breadcrumbs"]["values"]:
        crumb.pop("timestamp", None)

    assert event["breadcrumbs"]["values"] == expected_breadcrumbs


def test_clickhouse_client(mytracelight_init, capture_items) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        traces_sample_rate=1.0,
        data_collection={"database_query_data": True},
    )
    items = capture_items("span")

    with mytracelight_sdk.start_span(name="custom parent"):
        client = Client("localhost")
        client.execute("DROP TABLE IF EXISTS test")
        client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
        client.execute("INSERT INTO test (x) VALUES", [{"x": 100}])
        client.execute("INSERT INTO test (x) VALUES", ((i,) for i in range(3)))

        res = client.execute("SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 2})
        assert res[0][0] == 100

    mytracelight_sdk.flush()

    spans = [item.payload for item in items]
    assert len(spans) > 1  # sanity check that db spans were actually streamed

    for span in spans:
        attribute_keys = {
            attribute["name"] if isinstance(attribute, dict) else attribute
            for attribute in span.get("attributes", {})
        }
        assert "db.result" not in attribute_keys


def test_clickhouse_client_send_data_generator(mytracelight_init, capture_events) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        data_collection={"database_query_data": True},
    )
    events = capture_events()

    client = Client("localhost")
    client.execute("DROP TABLE IF EXISTS test")
    client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
    client.execute("INSERT INTO test (x) VALUES", ((i,) for i in range(3)))

    res = client.execute("SELECT sum(x) FROM test")
    assert res[0][0] == 3

    capture_message("hi")

    (event,) = events

    (insert_breadcrumb,) = [
        crumb
        for crumb in event["breadcrumbs"]["values"]
        if crumb["message"] == "INSERT INTO test (x) VALUES"
    ]

    assert "db.params" not in insert_breadcrumb["data"]


def test_clickhouse_client_send_data_generator_with_data_collection_disabled(
    mytracelight_init, capture_events
) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        data_collection={"database_query_data": False},
    )
    events = capture_events()

    client = Client("localhost")
    client.execute("DROP TABLE IF EXISTS test")
    client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
    client.execute("INSERT INTO test (x) VALUES", ((i,) for i in range(3)))

    res = client.execute("SELECT sum(x) FROM test")
    assert res[0][0] == 3

    capture_message("hi")

    (event,) = events

    (insert_breadcrumb,) = [
        crumb
        for crumb in event["breadcrumbs"]["values"]
        if crumb["message"] == "INSERT INTO test (x) VALUES"
    ]

    assert "db.params" not in insert_breadcrumb["data"]


def test_clickhouse_client_spans(
    mytracelight_init,
    capture_items,
):
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        traces_sample_rate=1.0,
    )
    items = capture_items("span")

    trace_id = None
    span_id = None

    with mytracelight_sdk.start_span(name="custom parent") as span:
        trace_id = span.trace_id
        span_id = span.span_id

        client = Client("localhost")
        client.execute("DROP TABLE IF EXISTS test")
        client.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
        client.execute("INSERT INTO test (x) VALUES", [{"x": 100}])
        client.execute("INSERT INTO test (x) VALUES", [[170], [200]])

        res = client.execute(
            "SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 150}
        )
        assert res[0][0] == 370

    mytracelight_sdk.flush()
    spans = [item.payload for item in items]

    expected_spans = [
        {
            "name": "DROP TABLE IF EXISTS test",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "mytracelight.op": "db",
                "db.query.text": "DROP TABLE IF EXISTS test",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "CREATE TABLE test (x Int32) ENGINE = Memory",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "mytracelight.op": "db",
                "db.query.text": "CREATE TABLE test (x Int32) ENGINE = Memory",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "INSERT INTO test (x) VALUES",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "mytracelight.op": "db",
                "db.query.text": "INSERT INTO test (x) VALUES",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "INSERT INTO test (x) VALUES",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "mytracelight.op": "db",
                "db.query.text": "INSERT INTO test (x) VALUES",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "SELECT sum(x) FROM test WHERE x > 150",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "mytracelight.op": "db",
                "db.query.text": "SELECT sum(x) FROM test WHERE x > 150",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "custom parent",
            "attributes": [],
            "trace_id": trace_id,
        },
    ]

    for span in expected_spans:
        span["attributes"] = ApproxDict(span["attributes"])

    for span in spans:
        span.pop("span_id", None)
        span.pop("start_timestamp", None)
        span.pop("end_timestamp", None)
        span.pop("is_segment", None)
        span.pop("status", None)

    assert spans == expected_spans


def test_clickhouse_dbapi_breadcrumbs(mytracelight_init, capture_events) -> None:
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
    )
    events = capture_events()

    conn = connect("clickhouse://localhost")
    cursor = conn.cursor()
    cursor.execute("DROP TABLE IF EXISTS test")
    cursor.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
    cursor.executemany("INSERT INTO test (x) VALUES", [{"x": 100}])
    cursor.executemany("INSERT INTO test (x) VALUES", [[170], [200]])
    cursor.execute("SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 150})
    res = cursor.fetchall()

    assert res[0][0] == 370

    capture_message("hi")

    (event,) = events

    expected_breadcrumbs: "list[dict[str, Any]]" = [
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "DROP TABLE IF EXISTS test",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "CREATE TABLE test (x Int32) ENGINE = Memory",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "INSERT INTO test (x) VALUES",
            "type": "default",
        },
        {
            "category": "query",
            "data": {
                "db.system": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.name": "",
                "db.user": "default",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "message": "SELECT sum(x) FROM test WHERE x > 150",
            "type": "default",
        },
    ]

    for crumb in expected_breadcrumbs:
        crumb["data"] = ApproxDict(crumb["data"])

    for crumb in event["breadcrumbs"]["values"]:
        crumb.pop("timestamp", None)

    assert event["breadcrumbs"]["values"] == expected_breadcrumbs


def test_clickhouse_dbapi_spans(
    mytracelight_init,
    capture_items,
):
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        traces_sample_rate=1.0,
    )
    items = capture_items("span")

    trace_id = None
    span_id = None

    with mytracelight_sdk.start_span(name="custom parent") as span:
        trace_id = span.trace_id
        span_id = span.span_id

        conn = connect("clickhouse://localhost")
        cursor = conn.cursor()
        cursor.execute("DROP TABLE IF EXISTS test")
        cursor.execute("CREATE TABLE test (x Int32) ENGINE = Memory")
        cursor.executemany("INSERT INTO test (x) VALUES", [{"x": 100}])
        cursor.executemany("INSERT INTO test (x) VALUES", [[170], [200]])
        cursor.execute("SELECT sum(x) FROM test WHERE x > %(minv)i", {"minv": 150})

    mytracelight_sdk.flush()
    spans = [item.payload for item in items]

    expected_spans = [
        {
            "name": "DROP TABLE IF EXISTS test",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "db.query.text": "DROP TABLE IF EXISTS test",
                "mytracelight.op": "db",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "CREATE TABLE test (x Int32) ENGINE = Memory",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "db.query.text": "CREATE TABLE test (x Int32) ENGINE = Memory",
                "mytracelight.op": "db",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "INSERT INTO test (x) VALUES",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "db.query.text": "INSERT INTO test (x) VALUES",
                "mytracelight.op": "db",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "INSERT INTO test (x) VALUES",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "db.query.text": "INSERT INTO test (x) VALUES",
                "mytracelight.op": "db",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "SELECT sum(x) FROM test WHERE x > 150",
            "attributes": {
                "db.system.name": "clickhouse",
                "db.driver.name": "clickhouse-driver",
                "db.namespace": "",
                "db.user": "default",
                "db.query.text": "SELECT sum(x) FROM test WHERE x > 150",
                "mytracelight.op": "db",
                "mytracelight.origin": "auto.db.clickhouse_driver",
                "server.address": "localhost",
                "server.port": 9000,
            },
            "trace_id": trace_id,
            "parent_span_id": span_id,
        },
        {
            "name": "custom parent",
            "attributes": [],
            "trace_id": trace_id,
        },
    ]

    for span in expected_spans:
        span["attributes"] = ApproxDict(span["attributes"])

    for span in spans:
        span.pop("span_id", None)
        span.pop("start_timestamp", None)
        span.pop("end_timestamp", None)
        span.pop("is_segment", None)
        span.pop("status", None)

    assert spans == expected_spans


def test_span_origin(mytracelight_init, capture_items):
    mytracelight_init(
        integrations=[ClickhouseDriverIntegration()],
        traces_sample_rate=1.0,
    )
    items = capture_items("span")

    with mytracelight_sdk.start_span(name="custom parent"):
        conn = connect("clickhouse://localhost")
        cursor = conn.cursor()
        cursor.execute("SELECT 1")

    mytracelight_sdk.flush()
    spans = [item.payload for item in items]

    assert spans[1]["attributes"]["mytracelight.origin"] == "manual"
    assert spans[0]["attributes"]["mytracelight.origin"] == "auto.db.clickhouse_driver"
