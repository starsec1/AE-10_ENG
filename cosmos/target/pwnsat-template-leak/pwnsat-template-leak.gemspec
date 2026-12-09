# encoding: ascii-8bit
Gem::Specification.new do |s|
  s.name        = 'pwnsat-template-leak'
  s.summary     = 'TEMPLATE_FILE path traversal (CVE-2026-147525)'
  s.description = 'Starsec AE-10 ground-station lab plugin. Intentionally vulnerable target for teaching. Not for production.'
  s.licenses    = ['MIT']
  s.authors     = ['Starsec']
  s.email       = ['info@starsec.io']
  s.homepage    = 'https://github.com/starsec1/AE-10_ENG'
  s.platform    = Gem::Platform::RUBY
  s.required_ruby_version = '>= 3.0'
  s.version     = ENV['VERSION'] || '1.0.0'
  s.files       = Dir.glob("{targets,lib,microservices}/**/*") + %w(README.md LICENSE.md plugin.txt)
end
