package com.jai.spring_security_6.service;

import com.jai.spring_security_6.dto.RegisterRequest;
import com.jai.spring_security_6.entities.Role;
import com.jai.spring_security_6.entities.User;
import com.jai.spring_security_6.repo.RoleRepository;
import com.jai.spring_security_6.repo.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.List;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    private  final RoleRepository roleRepository;

    public CustomUserDetailsService(UserRepository userRepository,
                                    PasswordEncoder passwordEncoder, RoleRepository roleRepository) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.roleRepository = roleRepository;
    }

    // Load user for authentication
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));

        // Convert roles from DB -> GrantedAuthority
        var authorities = user.getRoles().stream()
                .map(role -> new org.springframework.security.core.authority.SimpleGrantedAuthority(role.getRoleName()))
                .toList();

        return org.springframework.security.core.userdetails.User.builder()
                .username(user.getUsername())
                .password(user.getPassword())
                .disabled(!user.isEnabled())
                .authorities(user.getRoles().stream()
                        .map(role -> role.getRoleName()) // ROLE_USER, ROLE_ADMIN
                        .toArray(String[]::new))
                .build();
    }


    public User register(RegisterRequest request) {
        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setEnabled(true);

        // Normalize role name
        String roleName = request.getRole().toUpperCase().startsWith("ROLE_")
                ? request.getRole().toUpperCase()
                : "ROLE_" + request.getRole().toUpperCase();

        // Only allow USER and ADMIN
        List<String> allowedRoles = List.of("ROLE_USER", "ROLE_ADMIN");
        if (!allowedRoles.contains(roleName)) {
            throw new IllegalArgumentException("Invalid role: " + roleName);
        }

        // Find or create role
        Role role = roleRepository.findByRoleName(roleName)
                .orElseGet(() -> {
                    Role newRole = new Role();
                    newRole.setRoleName(roleName);
                    return roleRepository.save(newRole);
                });

        user.setRoles(Collections.singleton(role));

        return userRepository.save(user);
    }

}
