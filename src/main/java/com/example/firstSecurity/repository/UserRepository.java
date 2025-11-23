package com.example.firstSecurity.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import com.example.firstSecurity.entity.User;


/**
 * JPA repository for User entity.
 * We expose findByUsername used by UserDetailsService.
 */
@Repository
public interface UserRepository extends JpaRepository<User, Long> {
	
	 User findByUsername(String username);

}