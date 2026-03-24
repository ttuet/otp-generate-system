package com.example.otp.service;

import com.example.otp.model.entity.Customer;
import com.example.otp.repository.CustomerRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
@RequiredArgsConstructor
public class CustomerService {

    private final CustomerRepository customerRepository;

    public Optional<Customer> findByDocId(String docId) {
        return customerRepository.findByDocId(docId);
    }

    public String maskPhone(String phone) {
        if (phone == null || phone.length() < 4) {
            return "****";
        }
        int visibleDigits = 4;
        int maskLength = phone.length() - visibleDigits;
        return "*".repeat(maskLength) + phone.substring(maskLength);
    }
}
