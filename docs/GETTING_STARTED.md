# Getting started

From a clone to a first finding with docker compose, on synthetic data. The steps below were run as written on 2026-11-26; the times are from that run on a four-core machine. Everything else (every setting, running without Docker, production practice) is in [DEPLOYMENT.md](../DEPLOYMENT.md).

You need Docker with the Compose plugin.

## 1. Start the stack

```bash
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS
cp .env.example .env
```

Set `DB_PASSWORD` in `.env` to a password of your own. It is the only setting a first run needs; an empty or placeholder value is refused.

```bash
GENERATOR_ANOMALY_RATE=0 docker compose --profile testdata up -d
```

This builds the image and starts Kafka, PostgreSQL, ingestion, the detection service and a generator that sends normal readings for three simulated devices, one round a second. It also creates the model signing key pair and the database roles. After the build, the start took about 20 seconds.

In the first seconds the generator logs `Topic sensor_data not found in cluster metadata` (and the same for the other topics). The broker creates the topics on first use, and the messages stop.

The detection service now logs that it is waiting for models. That is expected: there is nothing to detect with until the first training.

## 2. Train

Let the generator run for about five minutes, then train:

```bash
docker compose --profile train run --rm trainer
```

Training needs at least 50 records per layer (`TRAIN_MIN_RECORDS`) and fails without writing anything if a layer has fewer. After five minutes there were 945 per layer, and training took about ten seconds. The detection service loads the signed models by itself; there is nothing to restart.

Whatever the first training window holds becomes normal, which is why the generator sent no anomalies during it (see "Training" in [DEPLOYMENT.md](../DEPLOYMENT.md)).

## 3. See a finding

Let the generator send anomalies too (about one round in a hundred per device):

```bash
docker compose --profile testdata up -d
```

Then look at what detection found:

```bash
docker compose --profile view run --rm view findings
```

```
WINDOW START         SOURCE    KIND     SEVERITY  CORRELATED  LAYERS                      REV  INCIDENT
2026-11-26T02:28:00  device-3  anomaly  high      yes         sensor,network,application  1    52b1dd22f6d3
```

The first finding was stored about three minutes after the anomalies began: a finding is stored when its 60-second window has closed. `view incidents` groups the findings of one source into incidents. Findings of medium severity and above are also published to the Kafka topic `cps_alerts`.

To stop and delete everything, including the stored records, the models and the signing key:

```bash
docker compose --profile testdata down -v
```

## 4. Your own plant

The generator stands in for your producers. To monitor a real plant, decide these, in this order:

1. **How readings arrive, and whether you need Kafka.** A single site whose readings come through one bridge can run without a broker (see "Without Kafka" in [DEPLOYMENT.md](../DEPLOYMENT.md)); the steps above work the same with `-f docker-compose.yml -f docker-compose.direct.yml`. Otherwise, either your systems produce JSON records to the three Kafka topics (see "Message Format" in [README.md](../README.md)), or a bridge reads them from MQTT or Modbus/TCP (see "Bridges from OT sources" in [DEPLOYMENT.md](../DEPLOYMENT.md)).
2. **Which fields a record has.** The built-in fields suit the generator. A plant names its own in `FEATURES_FILE` (see "Measurement fields and features" in [DETECTION.md](DETECTION.md)).
3. **What you train on.** A period you believe is free of attacks and that covers normal operation, including its slow changes (see "Training" in [DEPLOYMENT.md](../DEPLOYMENT.md)).
4. **Where alerts go.** Kafka by default; syslog, CEF and STIX 2.1 are optional (see "Alerts" in [DEPLOYMENT.md](../DEPLOYMENT.md)).

Before exposing anything beyond one host, read "Production Best Practices" in [DEPLOYMENT.md](../DEPLOYMENT.md): the compose stack runs Kafka without TLS or authentication inside its own network unless you add the TLS override.

What to expect from detection on real plant data, and what it misses, is in [RESULTS.md](RESULTS.md).
