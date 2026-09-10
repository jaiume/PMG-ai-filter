package Mail::SpamAssassin::Plugin;

use strict;
use warnings;

sub new {
  my ($class) = @_;
  return bless({ registered_eval_rules => [] }, $class);
}

sub register_eval_rule {
  my ($self, $name) = @_;
  push @{$self->{registered_eval_rules}}, $name;
  return 1;
}

sub register_hook {
  return 1;
}

1;
