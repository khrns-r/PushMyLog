<?php
namespace PushMyLog;

/** An error with a status code that is safe to show to the caller. */
final class HttpError extends \RuntimeException
{
    public function __construct(public readonly int $status, string $message, public readonly ?int $retryAfter = null)
    {
        parent::__construct($message);
    }
}
