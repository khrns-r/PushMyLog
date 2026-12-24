<?php
namespace PushMyLog\Web;

use Latte\Engine;
use PushMyLog\Level;

final class View
{
    private Engine $latte;

    public function __construct(private array $shared, string $timezone)
    {
        $root = dirname(__DIR__, 2);
        is_dir("$root/storage/cache") || @mkdir("$root/storage/cache", 0700, true);
        $tz = new \DateTimeZone($timezone);
        $this->latte = new Engine();
        $this->latte->setLoader(new \Latte\Loaders\FileLoader("$root/views"));
        $this->latte->setTempDirectory("$root/storage/cache");
        $this->latte->addFilter('when', fn($ms, $format = 'd M H:i:s') => (new \DateTimeImmutable('@' . intdiv((int) $ms, 1000)))->setTimezone($tz)->format($format));
        $this->latte->addFilter('level', Level::name(...));
        $this->latte->addFilter('group', fn($n) => Level::group((int) $n));
        $this->latte->addFilter('num', fn($n) => number_format((float) $n));
    }

    public function render(string $name, array $data = []): string
    {
        return $this->latte->renderToString("$name.latte", $data + $this->shared);
    }
}
