<?php
namespace PushMyLog\Web;

use Latte\Engine;
use PushMyLog\Level;

use const PushMyLog\VERSION;

final class View
{
    private Engine $latte;
    private \DateTimeZone $tz;

    public function __construct(private array $shared, string $timezone)
    {
        $root = dirname(__DIR__, 2);
        $cache = "$root/storage/cache/" . VERSION; // a new version never meets old templates
        is_dir("$cache") || @mkdir($cache, 0700, true);
        $this->tz = new \DateTimeZone($timezone);
        $this->latte = new Engine();
        $this->latte->setLoader(new \Latte\Loaders\FileLoader("$root/views"));
        $this->latte->setTempDirectory($cache);
        $this->latte->addFilter('when', $this->when(...));
        $this->latte->addFilter('level', Level::name(...));
        $this->latte->addFilter('group', fn($n) => Level::group((int) $n));
        $this->latte->addFilter('num', fn($n) => number_format((float) $n));
    }

    public function render(string $name, array $data = []): string
    {
        return $this->latte->renderToString("$name.latte", $data + $this->shared);
    }

    /** Milliseconds since 1970 in the display time zone. */
    public function when(mixed $ms, string $format = 'd M H:i:s'): string
    {
        return (new \DateTimeImmutable('@' . intdiv((int) $ms, 1000)))->setTimezone($this->tz)->format($format);
    }
}
