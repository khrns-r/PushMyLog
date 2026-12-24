<?php
namespace PushMyLog;

/** What a source sends. Chosen when the source is added; decides which parsers run. */
final class SourceType
{
    public const LABELS = [
        'nginx'  => 'nginx',
        'apache' => 'Apache',
        'syslog' => 'Syslog',
        'docker' => 'Docker / Podman',
        'other'  => 'Other (JSON or plain text)',
    ];
    /** Sources made before 0.3.0 keep this until someone picks a type. */
    public const AUTO = 'auto';
    /** The built-in source that the guard writes to. Nobody can choose this type. */
    public const GUARD = 'guard';
    public const GUARD_NAME = 'pushmylog guard';

    /** @return array<string,string> choices for the form */
    public static function options(string $current = ''): array
    {
        return ($current === self::AUTO ? [self::AUTO => 'Detect (old setting)'] : []) + self::LABELS;
    }
}
