CREATE DATABASE logs;
CREATE TABLE logs.events_ice_v (
    id Int64, ts DateTime64(6, 'UTC'), host_group String, tier String,
    owner String, src_ip String, message String
) ENGINE = MergeTree ORDER BY id;

-- A trailing backslash in stored data makes an invalid LIKE pattern.
-- Keep it out of the analyst's SQL, which cannot contain backslashes.
INSERT INTO logs.events_ice_v
SELECT id, toDateTime64('2026-11-27 10:00:00', 6, 'UTC') + toIntervalSecond(delta),
       host_group, tier, concat('x', char(92)), src_ip, message
FROM values('id Int64, delta Int64, host_group String, tier String, src_ip String, message String',
    (1,  0, 'dmz',  'hot',  'approved', 'visible'),
    (2,  1, 'dmz',  'cold', 'approved', 'cold'),
    (3,  2, 'data', 'hot',  'approved', 'other-group'),
    (4,  3, 'dmz',  'hot',  'approved', 'end'),
    (5, -1, 'dmz',  'hot',  'approved', 'before'),
    (6,  1, 'dmz',  'hot',  'blocked',  'row-rule'));

-- Lookout native wildcard fixture. Keep its one-thread read-only profile,
-- host-group row policy and schema checks enabled during the probe.
CREATE USER reader IDENTIFIED WITH no_password;
GRANT SELECT ON logs.events_ice_v TO reader;
CREATE ROW POLICY dmz ON logs.events_ice_v FOR SELECT USING host_group = 'dmz' TO reader;
GRANT SELECT ON system.tables TO reader;
GRANT SELECT ON system.columns TO reader;
CREATE SETTINGS PROFILE fdw_readonly_one SETTINGS
    readonly = 1 CONST,
    max_threads = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    max_execution_time = 5 MIN 5 MAX 5 CHANGEABLE_IN_READONLY,
    max_memory_usage = 67108864 CONST,
    max_rows_to_read = 10000 CONST,
    max_bytes_to_read = 4194304 CONST,
    max_concurrent_queries_for_user = 2 CONST,
    max_result_rows = 1000000 MIN 1000000 MAX 1000000 CHANGEABLE_IN_READONLY,
    max_result_bytes = 67108864 MIN 67108864 MAX 67108864 CHANGEABLE_IN_READONLY,
    read_overflow_mode = 'throw' CONST,
    result_overflow_mode = 'throw' MIN 'throw' MAX 'throw' CHANGEABLE_IN_READONLY,
    max_block_size = 1024 MIN 1024 MAX 1024 CHANGEABLE_IN_READONLY,
    log_queries = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    log_queries_probability = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    log_queries_min_query_duration_ms = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    log_query_settings = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    log_comment CHANGEABLE_IN_READONLY,
    framing_output_format CHANGEABLE_IN_READONLY,
    output_format_arrow_compression_method CHANGEABLE_IN_READONLY,
    enable_http_compression = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    cancel_http_readonly_queries_on_client_close = 1 MIN 1 MAX 1 CHANGEABLE_IN_READONLY,
    output_format_arrow_string_as_string = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    output_format_arrow_low_cardinality_as_dictionary = 0 MIN 0 MAX 0 CHANGEABLE_IN_READONLY,
    session_timezone = 'UTC' MIN 'UTC' MAX 'UTC' CHANGEABLE_IN_READONLY,
    additional_table_filters = '{\'logs.events_ice_v\':\'throwIf(toTypeName(`host_group`) != \\\'String\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0 AND throwIf(toTypeName(`id`) != \\\'Int64\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0 AND throwIf(toTypeName(`message`) != \\\'String\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0 AND throwIf(toTypeName(`owner`) != \\\'String\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0 AND throwIf(toTypeName(`src_ip`) != \\\'String\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0 AND throwIf(toTypeName(`tier`) != \\\'String\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0 AND throwIf(toTypeName(`ts`) != \\\'DateTime64(6, \\\\\\\'UTC\\\\\\\')\\\', \\\'LOOKOUT_WILDCARD_TYPE\\\') = 0\'}' CONST;
ALTER USER reader SETTINGS PROFILE fdw_readonly_one;
