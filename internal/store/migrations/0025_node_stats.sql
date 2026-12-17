-- An agent that measures its containers itself, and sends the figures to
-- VictoriaMetrics, says so on its poll (stats=1): sg-otel on its node then
-- loses the Docker socket.
ALTER TABLE nodes ADD COLUMN stats INTEGER NOT NULL DEFAULT 0;
