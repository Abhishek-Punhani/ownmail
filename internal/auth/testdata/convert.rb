# Makes rfc7208-tests.json from the public suite (github.com/sdgathman/pyspf, test/).
# Every value stays text, because YAML would turn some IPv6 addresses into other types.
require 'yaml'
require 'json'
def conv(n)
  case n
  when Psych::Nodes::Mapping then Hash[n.children.each_slice(2).map { |k, v| [k.value, conv(v)] }]
  when Psych::Nodes::Sequence then n.children.map { |x| conv(x) }
  else n.value
  end
end
puts JSON.generate(Psych.parse_stream(File.read(ARGV[0])).children.map { |d| conv(d.root) })
