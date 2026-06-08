package Mail::SpamAssassin::Logger;

use strict;
use warnings;
use Exporter qw(import);

our @EXPORT_OK = qw(dbg info warn);

sub dbg  { return 1; }
sub info { return 1; }
sub warn { CORE::warn(@_); return 1; }

1;
