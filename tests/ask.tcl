#!/usr/bin/tclsh
package require pam

fconfigure stdout -buffering none
fconfigure stdin -buffering none

puts -nonewline "Username: "
gets stdin user

puts -nonewline "Password: "
gets stdin pass

puts [pam "sudo" $user $pass]
